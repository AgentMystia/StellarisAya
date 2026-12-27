"""Exact adaptive trace equivalence of finite controlled stochastic machines.

Every active state accepts every input and emits one observation. A terminal
state emits no further events. Its class is observable on entry, including
at time zero. The same input may have arbitrary hidden random successors.
"""
from collections import defaultdict, deque
from collections.abc import Mapping
from fractions import Fraction as Q
from hashlib import sha256
import json
from pathlib import Path


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _rational(value):
    _require(type(value) in (int, str, Q), "exact rational required")
    try:
        return Q(value)
    except (ValueError, ZeroDivisionError) as exc:
        raise ValueError("invalid rational") from exc


def _weights(mapping, keys):
    _require(isinstance(mapping, Mapping) and mapping.keys() <= keys, "invalid distribution keys")
    values = {k: _rational(v) for k, v in mapping.items()}
    _require(all(q > 0 for q in values.values()) and sum(values.values()) == 1,
             "explicit probabilities must be positive and sum to one")
    return values


class Machine:
    """rows[state][input] lists (observation, successor, probability).

    State names, commands and observations are strings. Terminal states are
    declared separately as {state: terminal_class}. A missing action on an
    active state is rejected. Model a visible refusal as an explicit response.
    """
    def __init__(self, inputs, initial, rows, *, terminal=None):
        terminal = {} if terminal is None else terminal
        _require(isinstance(rows, Mapping) and isinstance(terminal, Mapping),
                 "expected active and terminal state maps")
        _require(not set(rows).intersection(terminal), "terminal state has outgoing choices")
        states = set(rows) | set(terminal)
        _require(states and all(type(x) is str for x in states), "expected state names")
        _require(all(type(s) is str and s for s in terminal.values()), "terminal class required")
        _require(not isinstance(inputs, str), "input alphabet must be a collection")
        inputs = tuple(inputs)
        _require((inputs or not rows) and all(type(a) is str for a in inputs)
                 and len(set(inputs)) == len(inputs), "invalid input alphabet")
        self.inputs = frozenset(inputs)
        self.states = tuple(sorted(states))
        self.initial = _weights(initial, states)
        self.status = {s: terminal.get(s) for s in self.states}
        self.rows = {s: {} for s in self.states}
        for s, response in rows.items():
            _require(isinstance(response, Mapping) and response.keys() == self.inputs,
                     "each active state must accept the entire input alphabet")
            for action, edges in response.items():
                out = []
                for label, target, weight in edges:
                    q = _rational(weight)
                    _require(type(label) is str and target in states and q > 0,
                             "invalid observation, target or probability")
                    out.append((label, target, q))
                _require(sum(q for _, _, q in out) == 1, "transition row must sum to one")
                self.rows[s][action] = tuple(out)


def _word(machine, word):
    _require(isinstance(word, (list, tuple)), "input/output prefix required")
    result = []
    for pair in word:
        _require(isinstance(pair, (tuple, list)) and len(pair) == 2 and
                 all(type(x) is str for x in pair) and pair[0] in machine.inputs,
                 "invalid command/observation pair")
        result.append(tuple(pair))
    return tuple(result)


def _replay(machine, word):
    """Forward probability directly on one machine, without the block matrices."""
    values = machine.initial
    for action, observation in _word(machine, word):
        following = defaultdict(Q)
        for state, mass in values.items():
            for out, target, q in machine.rows[state].get(action, ()):
                if observation == out:
                    following[target] += mass*q
        values = following
    return values


def probability(machine, word, status=None):
    """Mass at the specified final status. None denotes still active."""
    _require(status is None or (type(status) is str and status), "invalid terminal class")
    return sum((q for s, q in _replay(machine, word).items() if machine.status[s] == status), Q())


def adaptive(machine, policy, steps):
    """Enumerate a finite adaptive experiment, preserving earlier termination.

    policy(history) supplies a normalized distribution over the next input.
    The result maps (tuple of input/observation pairs, status) to exact mass.
    """
    _require(type(steps) is int and steps >= 0, "nonnegative horizon required")
    live = {(): machine.initial}
    finished = defaultdict(Q)
    for depth in range(steps+1):
        following = {}
        for word, weights in live.items():
            inputs = None
            for s, mass in weights.items():
                status = machine.status[s]
                if status is not None or depth == steps:
                    finished[word, status] += mass
                    continue
                if inputs is None:
                    inputs = _weights(policy(word), machine.inputs)
                for action, p in inputs.items():
                    for out, target, q in machine.rows[s][action]:
                        child = word+((action, out),)
                        following.setdefault(child, defaultdict(Q))[target] += mass*p*q
        live = following
        if not live:
            break
    return dict(finished)


def _system(left, right):
    _require(left.inputs == right.inputs, "different input alphabets")
    initial, status = [], []
    matrices = defaultdict(list)
    for machine, sign in ((left, 1), (right, -1)):
        index = {key: j for j, key in enumerate(machine.states, len(initial))}
        for s in machine.states:
            initial.append(sign*machine.initial.get(s, Q()))
            status.append(machine.status[s])
            for action, edges in machine.rows[s].items():
                for out, target, q in edges:
                    matrices[action, out].append((index[s], index[target], q))
    return initial, status, {key: matrices[key] for key in sorted(matrices)}


def _push(row, matrix):
    result = [Q()]*len(row)
    for i, j, weight in matrix:
        if row[i]:
            result[j] += row[i]*weight
    return result


def _combination(coefficients, rows):
    result = [Q()]*len(rows[0])
    for c, row in zip(coefficients, rows, strict=True):
        if c:
            result = [v+c*x for v, x in zip(result, row, strict=True)]
    return result


def _identity(size):
    return [[Q(int(i == j)) for j in range(size)] for i in range(size)]


def _inverse(square):
    size = len(square)
    rows = [a+b for a, b in zip(square, _identity(size), strict=True)]
    for j in range(size):
        k = next(i for i in range(j, size) if rows[i][j])
        rows[j], rows[k] = rows[k], rows[j]
        rows[j] = [x/rows[j][j] for x in rows[j]]
        for i, row in enumerate(rows):
            if i != j and row[j]:
                rows[i] = [x-row[j]*v for x, v in zip(row, rows[j], strict=True)]
    return [r[size:] for r in rows]


def _private_system(pending):
    """Unobservable moves for a single pending command, before the next response."""
    _require(isinstance(pending, Mapping) and pending and all(type(k) is str for k in pending),
             "nonempty pending-state graph required")
    index = {s:i for i,s in enumerate(pending)}
    silent = [[Q()]*len(pending) for _ in pending]
    direct = [defaultdict(Q) for _ in pending]
    predecessors = defaultdict(set)
    for s,i in index.items():
        for label,t,weight in pending[s]:
            q = _rational(weight)
            _require(q > 0 and type(t) is str, "invalid private transition")
            if label is None:
                _require(t in index, "private successor is not pending")
                silent[i][index[t]] += q
                predecessors[index[t]].add(i)
            else:
                _require(type(label) is str, "expected visible response")
                direct[i][label,t] += q
        _require(sum(silent[i])+sum(direct[i].values()) == 1, "invalid private row sum")
    # In a finite chain every vertex reaching an exit gives a uniform
    # positive chance of some response in at most len(pending) steps.
    good = {i for i,row in enumerate(direct) if row}
    todo = list(good)
    while todo:
        for i in predecessors[todo.pop()] - good:
            good.add(i)
            todo.append(i)
    _require(len(good) == len(pending), "possible silent nontermination")
    exits = sorted(set().union(*(row.keys() for row in direct)))
    return silent, exits, [[row[k] for k in exits] for row in direct]


def private_responses(pending):
    """Collapse a finite private kernel exactly, including probabilistic loops.

    Each edge is (label, destination, mass). None for label continues the
    same command internally. A visible label returns to the public boundary.
    This requires almost sure response, and no intervening public choice.
    """
    silent, exits, direct = _private_system(pending)
    matrix = [[v-h for v,h in zip(unit,row,strict=True)]
              for unit,row in zip(_identity(len(pending)),silent,strict=True)]
    response = [_combination(row,direct) for row in _inverse(matrix)]
    result = {s:[(o,t,q) for (o,t),q in zip(exits,row,strict=True) if q]
              for s,row in zip(pending,response,strict=True)}
    for row in response:
        _require(all(x >= 0 for x in row) and sum(row) == 1, "non-stochastic absorption law")
    # Check the defining fixed-point equations by direct multiplication.
    for i,row in enumerate(silent):
        via = _combination(row,response)
        _require(response[i] == [x+y for x,y in zip(direct[i],via,strict=True)],
                 "incorrect private absorption solution")
    return result


def _encode(word):
    return [list(pair) for pair in word]


def compare(left, right):
    """Return a JSON-compatible invariant certificate or a shortest separating prefix."""
    initial, statuses, matrices = _system(left, right)
    classes = tuple(dict.fromkeys(statuses))
    width = len(left.states)
    queue = deque([(initial, ())])
    pivots, reduced, original, words = [], [], [], []
    while queue:
        row, word = queue.popleft()
        for status in classes:
            difference = sum((x for x, s in zip(row, statuses, strict=True) if s == status), Q())
            if difference:
                p = sum((x for x, s in zip(row[:width], statuses[:width], strict=True)
                         if s == status), Q())
                return dict(equal=False, word=_encode(word), status=status,
                            left=str(p), right=str(p-difference))
        remainder = row[:]
        for pivot, vector in zip(pivots, reduced, strict=True):
            if c := remainder[pivot]:
                remainder = [x-c*y for x, y in zip(remainder, vector, strict=True)]
        pivot = next((i for i, x in enumerate(remainder) if x), None)
        if pivot is None:
            continue
        pivots.append(pivot)
        reduced.append([x/remainder[pivot] for x in remainder])
        original.append(row)
        words.append(_encode(word))
        # Extend the actual reachable row. A reduced linear combination
        # would not in general describe any concrete observable history.
        for letter, matrix in matrices.items():
            child = _push(row, matrix)
            if any(child):
                queue.append((child, word+(letter,)))
    inverse = _inverse([[row[i] for i in pivots] for row in original])
    return dict(equal=True, dimension=len(initial), rank=len(pivots),
                words=words, pivots=pivots, inverse=[[str(x) for x in row] for row in inverse])


def verify(left, right, proof):
    """Verify by direct replay and exact matrix products, without a search or elimination."""
    _require(left.inputs == right.inputs, "different input alphabets")
    _require(type(proof) is dict and type(proof.get("equal")) is bool, "invalid proof")
    if not proof["equal"]:
        _require(set(proof) == {"equal","word","status","left","right"}, "invalid witness fields")
        p, q = (probability(m, proof["word"], proof["status"]) for m in (left, right))
        _require(p != q and (str(p), str(q)) == (proof["left"], proof["right"]),
                 "claimed prefix does not separate the machines")
        return True

    _require(set(proof) == {"equal","dimension","rank","words","pivots","inverse"},
             "invalid certificate fields")
    states = [(m,s) for m in (left,right) for s in m.states]
    d, rank = len(states), proof["rank"]
    _require(type(proof["dimension"]) is int and proof["dimension"] == d
             and type(rank) is int and 0 < rank <= d, "invalid rank or dimension")
    words, pivots, inv = proof["words"], proof["pivots"], proof["inverse"]
    _require(all(type(x) is list and len(x) == rank for x in (words,pivots,inv))
             and all(type(i) is int and 0 <= i < d for i in pivots)
             and len(set(pivots)) == rank, "invalid basis shape")
    _require(all(type(r) is list and len(r) == rank and all(type(x) is str for x in r)
                 for r in inv), "invalid inverse matrix")
    inverse = [[_rational(x) for x in row] for row in inv]

    def vector(word):
        a,b = _replay(left, word), _replay(right, word)
        return [a.get(s,Q()) for s in left.states]+[-b.get(s,Q()) for s in right.states]

    rows = [vector(w) for w in words]
    for row, unit in zip(rows, _identity(rank), strict=True):
        _require(_combination([row[i] for i in pivots], inverse) == unit,
                 "basis and claimed inverse do not multiply to the identity")

    def member(row):
        coordinates = _combination([row[i] for i in pivots], inverse)
        return _combination(coordinates, rows) == row

    _require(member(vector(())), "initial row outside claimed invariant")
    offsets = [{s:i+offset for i,s in enumerate(m.states)}
               for m,offset in ((left,0),(right,len(left.states)))]
    for row in rows:
        totals = defaultdict(Q)
        children = {}
        for i, (machine, state) in enumerate(states):
            weight = row[i]
            totals[machine.status[state]] += weight
            if not weight:
                continue
            index = offsets[int(i >= len(left.states))]
            for action, edges in machine.rows[state].items():
                for observation, target, q in edges:
                    key = action,observation
                    if key not in children:
                        children[key] = [Q()]*d
                    children[key][index[target]] += weight*q
        _require(not any(totals.values()), "terminal or active mass differs")
        _require(all(member(v) for v in children.values()), "invariant not closed")
    return True


def _digest(values):
    raw = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",",":"))
    return sha256(raw.encode()).hexdigest()


def observations_2311(root=None):
    """Read and cross-check observed joint labels, without assigning probabilities."""
    root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    annual = json.loads((root/"benchmarks/v25g-y2311.json").read_bytes())
    forks = json.loads((root/"evidence/v25g-y2311-forks.json").read_bytes())
    routes = json.loads((root/"evidence/route2311.json").read_bytes())
    _require(annual["date"] == "2311.01.01" and forks["screen"] == _digest(annual),
             "annual record mismatch")
    july, year = "autosave_2311.07.01", "2312.01.01"
    keys = ("end","actions","decisions","effects","autosaves","game_log","errors")
    groups, retained, labels = {}, {}, {}
    for row in annual["runs"]:
        tag = row["label"]
        record = {k: row[k] for k in keys}
        identity = _digest(record)
        _require(retained.setdefault(identity, record) == record, "ambiguous annual identity")
        groups.setdefault(identity, []).append(tag)
        archives = forks["archives"]
        j = archives[july]["position"][tag]
        k = archives[year]["position"][tag]
        _require(k["count"] == row["end"]["count"] and row["end"]["date"] == year
                 and archives[year]["entries"][tag] ==
                 {name: data["sha256"] for name, data in row["end"]["archive"].items()},
                 "annual checkpoint mismatch")
        sign = routes["prior"]["observed"][tag]
        _require(identity == routes["prior"]["histories"][str(sign)], "detached history")
        labels[tag] = dict(july=[j["tick"],j["count"]], end=[k["tick"],k["count"]],
                           order_changed=False, visible=identity, positive=sign)
    _require(groups == forks["groups"] and len(groups) == 2
             and [r["label"] for r in annual["runs"]] == forks["order"],
             "expected the two complete annual histories")
    for members in groups.values():
        _require(all(labels[t] == labels[members[0]] and
                     archives[july]["entries"][t] == archives[july]["entries"][members[0]]
                     for t in members), "inconsistent July grouping")

    # A diagnostic record compares each archive against a member of its
    # own earlier branch. Match the complete row before projecting anything.
    for row in routes["rows"]:
        tag = row["tag"].removeprefix("eq17")
        if tag not in ("O1","RA1","RA2","O2"):
            continue
        _require(tag not in labels, "duplicate diagnostic tag")
        baseline = labels["A1" if row["positive"] else "A2"]
        j, k = row["calendar"][july], row["calendar"][year]
        previous, current = j["positions"]
        end_before, end_after = k["positions"]
        _require([previous["tick"],previous["count"]] == baseline["july"]
                 and [end_before["tick"],end_before["count"]] == baseline["end"]
                 and baseline["positive"] == row["positive"] and end_before == end_after
                 and row["counts"] == [current["count"],end_after["count"]],
                 "unpaired calendar observations")
        _require(j["meta"]["equal"] and k["meta"]["equal"] and not j["gamestate"]["equal"]
                 and j["gamestate"]["first_keys"] == ["tick"]*2,
                 "missing July archive difference")
        changed = not k["gamestate"]["equal"]
        _require(changed == (tag == "O2")
                 and set(row["different"]) == ({"end","autosaves"} if changed else {"autosaves"}),
                 "unexpected annual difference")
        if changed:
            _require(k["gamestate"]["changed"] == ["fleet"]
                     and k["gamestate"]["first_keys"] == ["order_id"]*2,
                     "missing annual order difference")
        labels[tag] = dict(july=[current["tick"],current["count"]], end=baseline["end"],
                           order_changed=changed, visible=row["visible"], positive=row["positive"])
    _require({"O1","RA1","RA2","O2"} <= labels.keys() and labels["O1"] == labels["RA1"]
             and labels["O1"]["positive"] and not labels["RA2"]["positive"]
             and labels["O1"]["july"] == labels["O2"]["july"]
             and labels["O1"]["end"] == labels["O2"]["end"]
             and labels["O1"]["visible"] != labels["O2"]["visible"],
             "diagnostic histories do not support the chosen example")
    steps = next(p["steps"] for p in routes["pairs"] if p["tags"] == ["O1","O2"])
    _require(steps["ticks"] == 3598 and steps["ai_changes"] == steps["global_changes"] == 0,
             "expected identical controller and global streams")
    return labels


def year_model(labels, mode, *, view="joint"):
    """Synthetic input kernels. All masses and unrecorded choices are hypotheses."""
    _require(view in ("joint","checkpoints","annual","counts"), "unknown projection")
    early = {"A1":"2/5", "A2":"3/5"}
    weights = {
        "early": early, "split": early, "redraw": early,
        "shifted": {"O1":"2/5","RA2":"3/5"},
        "order_a": {"O1":"1/5","O2":"1/5","RA2":"3/5"},
        "order_b": {"O1":"1/10","O2":"3/10","RA2":"3/5"}
    }[mode]

    def july(tag):
        tick,count = labels[tag]["july"]
        return "July" if view == "annual" else f"2311.07.01/{tick}/{count}"

    def year(tag):
        record = labels[tag]
        tick,count = record["end"]
        token = f"2312.01.01/{tick}/{count}"
        if view == "joint":
            return token+"/"+record["visible"]
        if view != "counts" and record["order_changed"]:
            return token+"/fleet.order_id"
        return token

    def active(state, advance, pause=None):
        return {"Return":[("already answered",state,1)], "advance":advance,
                "pause":pause or [("paused",state,1)], "quit":[("exit","stopped",1)]}

    rows = {"start":active("start",[("awaiting input","start",1)])}
    for tag in weights:
        finals = weights if mode == "redraw" else {tag:1}
        post = "post-"+tag
        rows[post] = active(post,[(year(k),"finished",p) for k,p in finals.items()])
    if mode == "split":
        # Waiting changes the hidden path. (1/4,1/4,1/2) is stationary.
        selection = private_responses({
            "draw":[(None,"draw","1/3"),(None,"pair","1/3"),("accepted","z","1/3")],
            "pair":[("accepted","x","1/2"),("accepted","y","1/2")]
        })["draw"]
        pauses = {"x":[("paused","y",1)], "y":[("paused","z",1)],
                  "z":[("paused","x","1/2"),("paused","z","1/2")]}
        for state,p in zip(("x","y","z"),(Q(1,5),Q(1,3),Q(8,15)),strict=True):
            rows[state] = active(state,[(july("A1"),"post-A1",p),
                                        (july("A2"),"post-A2",1-p)],pauses[state])
    else:
        selection = [("accepted",k,p) for k,p in weights.items()]
        for tag in weights:
            rows[tag] = active(tag,[(july(tag),"post-"+tag,1)])
    rows["start"]["Return"] = selection
    return Machine(("Return","advance","pause","quit"), {"start":1}, rows,
                   terminal={"stopped":"quit","finished":"annual"})


def examples(labels):
    comparisons = {
        "hidden_paths": ("early","split","joint"),
        "independent_redraw": ("early","redraw","checkpoints"),
        "july_visible": ("early","shifted","checkpoints"),
        "july_omitted": ("early","shifted","annual"),
        "order_visible": ("order_a","order_b","joint"),
        "order_omitted": ("order_a","order_b","counts")
    }
    return {name: (year_model(labels,a,view=view), year_model(labels,b,view=view))
            for name,(a,b,view) in comparisons.items()}


def main():
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--certificates", action="store_true")
    choice.add_argument("--verify", type=Path)
    args = parser.parse_args()
    cases = examples(observations_2311())
    if args.verify:
        proofs = json.loads(args.verify.read_bytes())
        _require(proofs.keys() == cases.keys(), "incomplete certificate collection")
    else:
        proofs = {name: compare(a,b) for name,(a,b) in cases.items()}
    for name,(a,b) in cases.items():
        verify(a,b,proofs[name])
    if args.certificates:
        print(json.dumps(proofs, sort_keys=True, indent=2))
    else:
        summary = {name: {k:v for k,v in proof.items() if k not in ("words","pivots","inverse")}
                   for name,proof in proofs.items()}
        print(json.dumps(dict(assumptions="synthetic probabilities", verified=summary),
                         sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
