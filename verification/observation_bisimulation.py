"""Finite proofs for interaction boundaries, scheduling and clock sensitivity.

Only Python models and retained numeric observations are used. The models
give sufficient composition conditions and counterexamples. Their scheduling
probabilities are explicit examples, not estimates of a native scheduler.
"""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, replace
from fractions import Fraction as Q
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path

if __package__:
    from .observation_sets import Observations, history
else:
    from observation_sets import Observations, history


def check(cond, detail):
    if not cond:
        raise ValueError(detail)


class Machine:
    """Close a finite transducer with at most one private move per state.

    A row maps an externally selected choice to (observation, successor).
    None labels a deterministic silent move. Public moves may be available
    halfway through a private computation, in particular a FIFO publication.
    """
    def __init__(self, start, step):
        self.start, self.graph, self.normal = start, {}, {}
        todo = deque([start])
        while todo:
            state = todo.popleft()
            if state in self.graph:
                continue
            row = self.graph[state] = step(state)
            check(None not in row or row[None][0] is None, "observable private move")
            todo.extend(dst for _, dst in row.values() if dst not in self.graph)

        for state in self.graph:
            path = set()
            s = state
            while s not in self.normal and None in self.graph[s]:
                check(s not in path, "silent divergence")
                path.add(s)
                s = self.graph[s][None][1]
            end = self.normal.setdefault(s, s)
            self.normal.update(dict.fromkeys(path, end))

        self.public = {s: {a: (out, self.normal[t]) for a, (out, t) in row.items() if a is not None}
                       for s, row in self.graph.items()}
        self.diamonds = 0
        for s, end in self.normal.items():
            if s != end:
                for a, pair in self.public[s].items():
                    check(self.public[end].get(a) == pair, ("noncommuting move", a, s))
                    self.diamonds += 1

    def compare(self, other):
        """Every boundary choice is checked in both directions, including revisits."""
        initial = self.normal[self.start], other.normal[other.start]
        todo = deque([(initial, ())])
        seen = {initial}
        edges = 0
        while todo:
            (s, t), prefix = todo.popleft()
            left, right = self.public[s], other.public[t]
            for key in sorted(left.keys() | right.keys()):
                if key not in left or key not in right or left[key][0] != right[key][0]:
                    return dict(equal=False, witness=list(prefix+(key,)),
                                left=[left[key][0]] if key in left else [],
                                right=[right[key][0]] if key in right else [])
                pair = left[key][1], right[key][1]
                edges += 1
                if pair not in seen:
                    todo.append((pair, prefix+(key,)))
                    seen.add(pair)
        return dict(equal=True, pairs=len(seen), choices=edges,
                    raw_states=[len(m.graph) for m in (self, other)],
                    commuting_steps=[m.diamonds for m in (self, other)])

    def kernel(self, *, private_first):
        """Eliminate private moves with their exact selection probabilities.

        With private_first we finish the pure calculation then choose uniformly.
        Otherwise every currently enabled elementary step has equal weight.
        Successors are the *actual* post-states. A private move can still be
        pending when another worker performs the next public action.
        """
        rows = {}
        for start in self.graph:
            s, mass = start, Q(1)
            actions = Counter()
            while self.graph[s]:
                row = self.graph[s]
                if private_first and None in row:
                    s = row[None][1]
                    continue
                mass /= len(row)
                for key, (out, dest) in row.items():
                    if key is not None:
                        actions[((key, out), dest)] += mass
                if None not in row:
                    break
                s = row[None][1]
            rows[start] = actions
        return self.start, rows


def prefix_probabilities(left, right):
    """Compare *all* finite prefix probabilities by exact rational linear span.

    A kernel row maps (output, next state) to mass. A terminal state may
    have no moves. For each word retain its actual reachable vector until
    elimination, so a discrepancy comes with a concrete witness word.
    """
    initial = {}
    rows = {}
    for side, (start, kernel) in enumerate((left, right)):
        check(start in kernel, "initial state")
        initial[side, start] = Q(1 if side == 0 else -1)
        for s, row in kernel.items():
            check(not row or sum(row.values()) == 1, "unnormalized kernel")
            for (_, t), value in row.items():
                check(t in kernel and isinstance(value, (Q, int)) and value > 0, "invalid transition")
            rows[side, s] = row
    todo = deque([(initial, ())])
    basis = {}
    while todo:
        v, word = todo.popleft()
        if sum(v.values()) != 0:
            a = sum((m for (side, _), m in v.items() if side == 0), Q())
            return dict(equal=False, witness=list(word), left=str(a), right=str(a-sum(v.values())))
        w = v.copy()
        for pivot, row in basis.items():
            if coeff := w.get(pivot):
                for k, value in row.items():
                    w[k] = w.get(k, 0)-coeff*value
        pivot = next((k for k, value in w.items() if value), None)
        if pivot is None:
            continue
        basis[pivot] = {k: value/w[pivot] for k, value in w.items() if value}
        following = defaultdict(Counter)
        for key, value in v.items():
            side, _ = key
            for (event, t), weight in rows[key].items():
                following[event][side, t] += value*weight
        for event, child in following.items():
            todo.append((child, word+(event,)))
    return dict(equal=True, rank=len(basis), dimension=len(rows))


@dataclass(frozen=True, slots=True)
class Context:
    """Finite AND example. The writer publishes flag and pointer in FIFO order."""
    phase: str = "idle"
    memory: tuple = (0, 0, 0)   # flag, parent pointer, child slot
    program: tuple = ()
    queue: tuple = ()
    own: int | None = None     # consumer's pending write to the child
    flag: int = 0
    pointer: int = 0


def context(mode, *, see_temp=False):
    check(mode in ("original", "merged", "xor", "truncate", "early"), "context mode")
    inputs = ((0, 0), (0, 1 << 40), (1, 1), (255, 0))
    slot = 1 << 50

    def step(s):
        phase, mem, c, p = s.phase, s.memory, s.flag, s.pointer
        if phase == "stop":
            return {}
        if phase == "idle":
            moves = {f"start{i}": (data, Context("flag", mem, tuple(enumerate(data))))
                     for i, data in enumerate(inputs)}
            moves["stop"] = (mem, Context("stop"))
            return moves
        moves = {"observe": ((mem[2], p) if see_temp else mem[2], s)}
        if s.program:
            head = s.program[0]
            moves["issue"] = (head, replace(s, program=s.program[1:], queue=s.queue+(head,)))
        if s.queue:
            index, value = s.queue[0]
            updated = mem[:index]+(value,)+mem[index+1:]
            moves["publish"] = (s.queue[0], replace(s, memory=updated, queue=s.queue[1:]))
        if s.own is not None:
            moves["drain"] = (s.own, replace(s, memory=mem[:2]+(s.own,), own=None))
        if phase == "flag":
            moves["flag"] = (mem[0], replace(s, phase="pointer", flag=mem[0],
                                              pointer=mem[1] if mode == "early" else 0))
        elif phase == "pointer":
            value = p if mode == "early" else mem[1]
            moves["pointer"] = (value, replace(s, phase="test", pointer=value))
        elif phase == "test" and mode == "original":
            moves[None] = (None, replace(s, phase="slot" if c else "test_pointer"))
        elif phase == "test_pointer":
            moves[None] = (None, replace(s, phase="slot" if p else "callback"))
        elif phase == "test":
            z = c ^ p if mode == "xor" else c | p
            if mode == "truncate":
                z &= 0xffffffff
            moves[None] = (None, replace(s, phase="slot" if z else "callback", pointer=z))
        elif phase == "slot":
            moves["slot"] = (slot, replace(s, phase="store", pointer=slot if c else p))
        elif phase == "store":
            moves["store"] = (p, replace(s, phase="callback", own=p))
        elif phase == "callback":
            value = s.own if s.own is not None else mem[2]
            moves["callback"] = ((c, p, value), replace(s, phase="finish"))
        elif phase == "finish" and not s.program and not s.queue and s.own is None:
            moves["finish"] = (mem, Context(memory=mem))
        return moves
    return Machine(Context(), step)


def counter_race(delay):
    """Two non-atomic increments, with private work between A's load and store."""
    check(isinstance(delay, int) and delay >= 0, "invalid delay")
    start = 0, None, None, 0

    def step(state):
        x, a, b, wait = state
        if a == b == -1:
            return {"done": (x, start)}
        moves = {}
        if a is None:
            moves["read-A"] = (x, (x, x, b, delay))
        elif wait:
            moves[None] = (None, (x, a, b, wait-1))
        elif a != -1:
            moves["write-A"] = (a+1, (a+1, -1, b, 0))
        if b is None:
            moves["read-B"] = (x, (x, a, x, wait))
        elif b != -1:
            moves["write-B"] = (b+1, (b+1, a, -1, wait))
        return moves
    return Machine(start, step)


def race_distribution(machine, private_first):
    """Marginalize an entire two-worker episode up to its next reset."""
    start, kernel = machine.kernel(private_first=private_first)
    result, todo = Counter(), [(start, Q(1))]
    while todo:
        state, mass = todo.pop()
        for ((event, value), dest), p in kernel[state].items():
            if event == "done":
                check(dest == start, "incomplete reset")
                result[value] += mass*p
            else:
                todo.append((dest, mass*p))
    check(sum(result.values()) == 1, "incomplete race")
    return result


def clock_phases(period, requests):
    """Partition integer start phases by the first unequal floor-clock response.

    Each request gives two fixed cumulative elapsed times since launch in
    units of 1/period seconds. Offsets after the first mismatch are unused.
    Complexity depends on the number of requests, not the tick resolution.
    """
    check(type(period) is int and period > 0, "invalid period")
    events = defaultdict(list)
    previous = (0, 0)
    for i, times in enumerate(requests):
        a, b = times
        check(all(type(t) is int and t >= prev for t, prev in zip((a, b), previous)), "clock order")
        previous = a, b
        if a == b:
            continue
        width = min(period, abs(a-b))
        lo = (-max(a,b)) % period if width < period else 0
        hi = lo + width
        for start, stop in ((lo, min(hi, period)), (0, hi-period)):
            if start < stop:
                events[start].append((i, True))
                events[stop].append((i, False))
    active, counts = set(), Counter()
    cursor = 0
    for point in sorted(events):
        if point > cursor and active:
            counts[min(active)] += point-cursor
        for i, enter in events[point]:
            (active.add if enter else active.remove)(i)
        cursor = point
    check(not active, "clock interval")
    return dict(first=dict(counts), same=period-sum(counts.values()), period=period)


def replay_window(period, trace):
    """Common start times consistent with a recorded integer-seconds tape.

    Each element gives (baseline elapsed, candidate elapsed, recorded second).
    The start time is absolute, in the same units as the elapsed values.
    Elapsed offsets must have been obtained on the indicated response prefix.
    """
    check(type(period) is int and period > 0, "invalid period")
    previous = (0,0)
    source = trial = None
    intervals = []
    for a,b,second in trace:
        check(type(second) is int and type(a) is int and type(b) is int and
              a >= previous[0] and b >= previous[1], "invalid clock trace")
        previous = a,b
        def intersect(old, delta):
            lo = period*second-delta
            if old is None:
                return lo, lo+period
            return max(old[0],lo), min(old[1],lo+period)
        source = intersect(source,a)
        trial = intersect(trial,b)
        intervals.append(trial)
    check(source is not None and source[0] < source[1], "inconsistent baseline clock trace")
    lo,hi = source
    first = {}
    for i,(a,b) in enumerate(intervals):
        width = hi-lo
        lo,hi = max(lo,a),min(hi,b)
        remaining = max(0,hi-lo)
        if remaining < width:
            first[i] = width-remaining
        if not remaining:
            break
    return dict(source=source, shared=(lo,hi) if lo < hi else None, first=first)


def marker_orders(case):
    """Count legal orders from the existing one-read example, including its ghost publication."""
    order = history(case["threads"], case["chains"])
    check(order.events == ["h", "b", "r", "h+", "b+"], "marker alphabet")
    reader = Observations(order, case["visible"])
    counts = Counter()
    for seq in permutations(order.events):
        if all(seq.index(a) < seq.index(b) for a, b in order.edges):
            counts[tuple(reader.signature(seq, side)[0][1] for side in (0, 1))] += 1
    marginals = [Counter() for _ in range(2)]
    for pair, count in counts.items():
        for i, bit in enumerate(pair):
            marginals[i][bit] += count
    total = sum(counts.values())
    check(set(marginals[0]) == set(marginals[1]) == {True, False} and case["equal"],
          "marker support")
    return dict(orders=total, different=counts[True, False]+counts[False, True],
                read_one=[str(Q(col[True], total)) for col in marginals])


def predict(pairs, channel, left, right):
    """Predict a held-out comparison using only earlier first-mismatch summaries.

    Equal histories up to k along a path imply equality up to the smallest k
    on that path. At the bound, use the *reported values* on each side.
    """
    check(channel in ("global","controllers"), "unknown channel")
    keys = sorted({key for p in pairs for key in p["tags"]})
    check(left in keys and right in keys and left != right, "unknown pair")
    lengths = defaultdict(int)
    for p in pairs:
        x, y = p["tags"]
        check({x,y}!={left,right}, "held-out pair already supplied")
        lengths[x, y] = lengths[y, x] = p["first_each"][channel]["index"]
        lengths[x, x] = lengths[y, y] = p["synchronous"]["ticks"]
    for z in keys:
        for x in keys:
            for y in keys:
                lengths[x, y] = max(lengths[x, y], min(lengths[x, z], lengths[z, y]))
    for p in pairs:
        check(p["first_each"][channel]["index"] == lengths[tuple(p["tags"])],
              "contradictory prefix lengths")
    k = lengths[left, right]
    values = [{}, {}]
    for p in pairs:
        first = p["first_each"][channel]
        if first["index"] != k:
            continue
        changes = first["changes"] if channel == "controllers" else {"global":first["counts"]}
        for field, endpoints in changes.items():
            for tag, value in zip(p["tags"], endpoints, strict=True):
                for target, known in zip((left, right), values, strict=True):
                    if lengths[tag, target] > k:
                        check(known.setdefault(field, value) == value, "inconsistent prefixes")
    a, b = values
    differences = {q:[a[q],b[q]] for q in a.keys() & b.keys() if a[q] != b[q]}
    if differences:
        return dict(first=k, different=differences)
    # Equality on one controller field alone does not imply equality on all.
    return dict(at_least=k+int(channel=="global" and "global" in a and a==b))


def worker_evidence(opening, workers, held_out):
    """Model constraints from four independent task-enabled launches and their serial controls."""
    packed=json.dumps(workers,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
    check(held_out["planned"] == sha256(packed).hexdigest(), "different four-pair input")
    check((opening["save"],opening["settings"],opening["start_sha256"]) ==
          (workers["input"],workers["settings"],workers["start"]), "different opening")
    check({r["image"] for r in workers["runs"]} == set(opening["images"]) and
          workers["workers"] == workers["ai"] == 1, "worker controls")
    ticks={r["tag"]:r["ticks"] for r in workers["runs"]}
    ticks.update({r["tag"]:r["ticks_sha256"] for r in opening["runs"]})
    check({k:v["ticks"] for k,v in held_out["observations"].items()} == ticks, "different streams")
    check(set(held_out["extra"])=={"A1-P2","P1-A2"} and len(workers["pairs"])==4, "missing pair")
    checks = {}
    for channel in ("global", "controllers"):
        for labels, actual in held_out["extra"].items():
            a,b = labels.split("-")
            guess = predict(workers["pairs"],channel,"eq04w"+a,"eq04w"+b)
            record = actual[channel]
            if "first" in guess:
                changes=record["changes"] if channel=="controllers" else {"global":record["counts"]}
                check(record["index"]==guess["first"] and all(changes[k]==v for k,v
                      in guess["different"].items()),"missed worker prediction")
            else:
                check(record["index"]>=guess["at_least"], "prefix bound violated")
            checks[labels+" "+channel]=dict(predicted=guess, measured=record["index"])
    check(held_out["indices"][:2]==[233,234] and held_out["country"]==16777224, "counter boundary")
    profiles=held_out["observations"]
    serial=profiles[opening["runs"][0]["tag"]]["counts"]
    deltas={}
    for name, row in profiles.items():
        counts=row["counts"]
        delta=counts[1]-counts[0]
        check(counts[0]==serial[0] and all(x-counts[1]==y-serial[1] for x,y in
              zip(counts[1:],serial[1:],strict=True)), "changed counter gap")
        deltas[name]=delta
    return dict(deltas=deltas, comparisons=checks)


def route_kernel(symbols, positive, *, sticky):
    """Hypothetical repeat queries with the same marginal law at each visit."""
    row = {}
    kernel = {"start":row}
    for sign, mass in ((True,positive),(False,1-positive)):
        symbol = symbols[sign]
        if sticky:
            kernel[sign]={(symbol, sign):Q(1)}
        row[symbol, sign if sticky else "start"] = mass
    return "start", kernel


def routes(fixed, late):
    check(fixed["save"]==late["input"] and fixed["settings"]==late["settings"], "different late run")
    symbols = {"A":{}, "P":{}}
    summaries = {}
    fields = {"history":"history", "ticks":"ticks_sha256", "annual":"game",
              "autosaves":"autosaves_sha256", "paused":"paused", "final_count":"counter",
              "effects":"effects", "inputs":"inputs", "selections":"selections"}
    for r in late["runs"]:
        sign, role = r["route"]["positive"], r["role"]
        check(sign==r["predicted_positive"] and r["route"]["low_byte"]==7, "branch classification")
        check(symbols[role].setdefault(sign,r["history"])==r["history"], "different branch history")
        summary = tuple(r[k] for k in fields)
        check(summaries.setdefault(sign,summary)==summary, "different branch fields")
    check(symbols["A"]==symbols["P"] and len(set(symbols["A"].values()))==2, "incomplete branches")
    check(len(fixed["runs"])==2 and all(tuple(r[k] for k in fields.values())==summaries[True]
                                        for r in fixed["runs"]), "fixed history")
    a = route_kernel(symbols["A"],Q(1,3),sticky=True)
    b = route_kernel(symbols["P"],Q(1,3),sticky=True)
    redraw = route_kernel(symbols["P"],Q(1,3),sticky=False)
    return dict(positive_matches_fixed=True, common_layout=prefix_probabilities(a,b),
                redraw_control=prefix_probabilities(a,redraw))


def schedule_examples():
    old, new = counter_race(2), counter_race(1)
    results = {"boundary":old.compare(new)}
    for policy, private_first in (("boundary_uniform",True),("elementary_uniform",False)):
        laws = [race_distribution(m,private_first) for m in (old,new)]
        histories = prefix_probabilities(*(m.kernel(private_first=private_first) for m in (old,new)))
        # 51 serialized additions, then three independent pairs of additions.
        # This specifically tests whether *identical work counts* can produce
        # the four observed increments. It is not a fit to their frequencies.
        totals = []
        for law in laws:
            d = {51:Q(1)}
            for _ in range(3):
                nxt = Counter()
                for a, x in d.items():
                    for b, y in law.items():
                        nxt[a+b] += x*y
                d = nxt
            totals.append({n:str(p) for n,p in sorted(d.items())})
        results[policy]=dict(prefixes=histories, both_counted=[str(law[2]) for law in laws],
                             increments=totals)
    return results


def verify():
    folder=Path(__file__).resolve().parents[1]/"evidence"
    def read(name):
        return json.loads((folder/(name+".json")).read_bytes())
    fixed=read("v22-fixed")["P"]
    proof=read("proof-v22p")
    check({proof["original"],proof["candidate"]}==set(fixed["2200.01.01"]["images"]),
          "different context proof")
    guard=proof["context"]["proof"]
    check(all(guard[k]=="unsat" for k in ("same_choice","direct_value_and_flags",
                                          "preserved_when_no_selection","same_context_store")),
          "guard obligations")
    control=context("original")
    ctx={mode:control.compare(context(mode)) for mode in ("merged","early","xor","truncate")}
    check(ctx["merged"]["equal"] and all(not ctx[k]["equal"] for k in ("early","xor","truncate")),
          "context model")
    workers=worker_evidence(fixed["2200.01.01"],read("v22-workers"),read("v22-worker-prefixes"))
    scheduling=schedule_examples()
    for policy in ("boundary_uniform","elementary_uniform"):
        for counts in scheduling[policy]["increments"]:
            check(set(workers["deltas"].values()) <= set(counts), "counter range")
    clock=fixed["2310.03.25"]["trade_input"]
    check(clock["same_stock_history"] and clock["calls"]==53, "trade tape")
    arcs={step:clock_phases(1000, ((i*step+17,i*step+12) for i in range(clock["calls"])))
          for step in (1000,1010)}
    return dict(context=ctx, scheduling=scheduling, worker_evidence=workers,
                marker=marker_orders(read("observation-sets")["cases"]["movable_one"]),
                synthetic_clock_different_phases_per_1000={k:1000-v["same"] for k,v in arcs.items()},
                routes=routes(fixed["2320.03.25"], read("v22-late")),
                scope="Finite interaction models. Probability laws and clock offsets are examples. "
                      "The launch summaries constrain these examples, without identifying a scheduler.")


if __name__=="__main__":
    print(json.dumps(verify(),indent=1,sort_keys=True))
