"""Find one sequentially consistent history of recorded per-worker increments.

Reads sample the current cell. A worker's write publishes its own held read
plus one. Optional observations follow that write and precede its next read.
There is no ordering constraint between reports from different workers.
"""
from collections import Counter
from collections.abc import Mapping
from itertools import groupby


MAX = (1 << 32)-1


def _word(value):
    if type(value) is not int or not 0 <= value <= MAX:
        raise ValueError("expected an unsigned 32-bit counter")
    return value


def _inputs(initial, writes, final, observations):
    _word(initial)
    _word(final)
    if isinstance(writes,Mapping):
        streams = {k:tuple(row) for k,row in writes.items()}
    else:
        streams = {i:tuple(row) for i,row in enumerate(writes)}
    if observations is None:
        after = {}
    elif isinstance(observations,Mapping):
        if not observations.keys() <= streams.keys():
            raise ValueError("observation for unknown worker")
        after = observations
    else:
        after = dict(zip(streams,observations,strict=True))
    result = {}
    for k,values in streams.items():
        recorded = after.get(k)
        reports = (None,)*len(values) if recorded is None else tuple(recorded)
        result[k] = tuple((_word(x), None if y is None else _word(y))
                          for x,y in zip(values,reports,strict=True))
    return result


def validate(initial, writes, final, report, *, observations=None):
    """Replay every actual read, delayed publication and observation independently."""
    streams = _inputs(initial,writes,final,observations)
    if report.get("possible") is not True or not isinstance(report.get("schedule"),list):
        raise ValueError("missing witness")
    current = initial
    position = dict.fromkeys(streams,0)
    next_step = dict.fromkeys(streams,"read")
    held = {}
    for worker,step,i,value in report["schedule"]:
        if (worker not in streams or type(i) is not int or i != position[worker] or
                i >= len(streams[worker]) or step != next_step[worker]):
            raise ValueError("worker order")
        expected, seen = streams[worker][i]
        _word(value)
        if step=="read":
            if value != current:
                raise ValueError("stale read")
            held[worker] = value
            next_step[worker] = "write"
        elif step=="write":
            if value != expected or value != held.pop(worker)+1:
                raise ValueError("wrong publication")
            current = value
            if seen is not None:
                next_step[worker] = "observe"
            else:
                position[worker] += 1
                next_step[worker] = "read"
        else:
            if value != current or value != seen:
                raise ValueError("wrong observation")
            position[worker] += 1
            next_step[worker] = "read"
    if current!=final or held or any(position[k]!=len(s) for k,s in streams.items()):
        raise ValueError("wrong final value or incomplete history")
    return True


def _programs(streams):
    program = {}
    for worker, chain in streams.items():
        events = []
        for i,(value,seen) in enumerate(chain):
            events += [("read",i,value-1),("write",i,value)]
            if seen is not None:
                events.append(("observe",i,seen))
        program[worker] = events
    return program


class _Suffixes:
    """Intern equivalent unfinished programs and precompute local supply bounds."""
    def __init__(self, initial, final, program, counts):
        # Each lane counts occurrences of one value. Reserve one extra
        # high bit per lane for parallel comparison without borrowing.
        n = sum(counts.values())
        stride = (3*n+1).bit_length()+1
        self.unit = {v:1 << (stride*(v-initial)) for v in (initial,*counts)}
        self.guards = sum(self.unit.values()) << (stride-1)
        self.supply = sum(self.unit[v]*n for v,n in counts.items())
        # A virtual last read of 'final' can share a plateau with the
        # worker's last event. An empty suffix has no actual transitions.
        self.nodes = [(False,final,0)]
        self.need = [self.unit[final]]
        known = {}
        self.paths = {}
        for worker,events in program.items():
            node = 0
            path = [node]
            for kind,_,value in reversed(events):
                key = (kind=="write",value,node)
                if key not in known:
                    known[key] = len(self.nodes)
                    self.nodes.append(key)
                    writing, following, _ = self.nodes[node]
                    # A following read of this value can occur on the same
                    # plateau. A following write always needs a separate slot.
                    extra = self.unit[value] if writing or following!=value else 0
                    self.need.append(self.need[node]+extra)
                node = known[key]
                path.append(node)
            self.paths[worker] = path[::-1]

    def enough(self, state, supply):
        guarded = supply | self.guards
        return all((guarded-self.need[node]) & self.guards == self.guards for node in state)

    def settle(self, node, current):
        while node:
            writing,value,following = self.nodes[node]
            if writing or current!=value:
                break
            node = following
        return node

    def initial(self, current):
        return tuple(sorted(k for path in self.paths.values()
                            if (k := self.settle(path[0],current))))

    def publish(self, state, selected):
        _,value,following = self.nodes[selected]
        result = []
        for node in state:
            if node==selected:
                node = following
                selected = None   # consume only one equivalent worker
            tail = self.settle(node,value)
            if tail:
                result.append(tail)
        return tuple(sorted(result))

    def choices(self, state):
        # Group identical suffixes. Try low values first, retaining
        # every alternative in case a delayed low publication is needed.
        return iter(sorted((self.nodes[k][1],k) for k,_ in groupby(state) if self.nodes[k][0]))

    def label(self, program, initial, choices):
        """Turn an abstract path back into an explicit labeled event order."""
        index = dict.fromkeys(program,0)
        result = []

        def consume(worker):
            event = program[worker][index[worker]]
            result.append([worker,*event])
            index[worker] += 1
            return event[2]

        def reads(current):
            for worker,events in program.items():
                while index[worker]<len(events):
                    op,_,value = events[index[worker]]
                    if op=="write" or value!=current:
                        break
                    consume(worker)

        reads(initial)
        for selected in choices:
            worker = next(k for k,path in self.paths.items() if path[index[k]]==selected)
            reads(consume(worker))
        return result


def solve(initial, writes, final, *, observations=None, max_states=200_000):
    """Decide the existence of a common history, with a replayable witness.

    writes is a sequence of sequences or a mapping of worker ID to sequence.
    observations, where supplied, uses matching indices, with None for a
    missing observation. A missing worker row means no observations there.
    possible=None denotes an exhausted search budget, never infeasibility.
    """
    if type(max_states) is not int or max_states < 1:
        raise ValueError("invalid state limit")
    streams = _inputs(initial,writes,final,observations)
    counts = Counter(x for chain in streams.values() for x,_ in chain)
    result = dict(possible=False, reason=None, schedule=None, states=0, transitions=0,
                  writes=sum(counts.values()), observations=sum(y is not None
                         for chain in streams.values() for _,y in chain), rejected={})

    def reject(reason):
        result["reason"] = reason
        return result

    if not counts:
        if final!=initial:
            return reject("empty_history")
        return result | dict(possible=True,schedule=[])
    # Any first occurrence above the initial cell requires every intervening
    # value. Check before assigning lanes, even for sparse 32-bit inputs.
    if min(counts)<=initial or max(counts)-initial!=len(counts):
        return reject("missing_predecessor")
    if final not in counts or not any(row and row[-1] in ((final,None),(final,final))
                                      for row in streams.values()):
        return reject("no_last_writer")
    if any(y is not None and y not in counts for chain in streams.values() for _,y in chain):
        return reject("unpublished_observation")
    program = _programs(streams)
    pool = _Suffixes(initial,final,program,counts)
    start = pool.initial(initial)
    if not pool.enough(start,pool.supply):
        return reject("insufficient_publications")
    # Saturated states need no current word in the key. Every pending
    # read is waiting for a different value. The next action must write.
    visited = {start}
    path = []
    stack = [(start,pool.supply,pool.choices(start))]
    rejected = Counter()
    result["states"] = 1
    result["rejected"] = rejected
    while stack:
        state, inventory, choices = stack[-1]
        option = next(choices,None)
        if option is None:
            stack.pop()
            if path:
                path.pop()
            continue
        result["transitions"] += 1
        value, selected = option
        child = pool.publish(state,selected)
        rest = inventory-pool.unit[value]
        if not child:
            if value==final:
                result.update(possible=True,schedule=pool.label(program,initial,path+[selected]))
                validate(initial,{k:[x for x,_ in v] for k,v in streams.items()},final,result,
                         observations={k:[y for _,y in v] for k,v in streams.items()})
                return result
            rejected["final"] += 1
        elif child in visited:
            rejected["revisited"] += 1
        elif not pool.enough(child,rest):
            rejected["supply"] += 1
        elif len(visited)>=max_states:
            result["possible"] = None
            return reject("state_limit")
        else:
            visited.add(child)
            result["states"] += 1
            path.append(selected)
            stack.append((child,rest,pool.choices(child)))
    return reject("exhausted")
