"""Exact pathwise cost dominance on a finite aligned interaction graph.

Choices include all shared external responses and scheduler choices needed
to make each step deterministic. Costs are additive per named dimension.
No probability law or machine-time interpretation is inferred.
"""
from collections import deque
from collections.abc import Mapping
from fractions import Fraction as Q
import json
from pathlib import Path
from typing import NamedTuple


def _check(test, message):
    if not test:
        raise ValueError(message)


def _number(value):
    _check(type(value) in (int,Q,str), "exact rational required")
    try:
        return Q(value)
    except (ValueError, ZeroDivisionError) as exc:
        raise ValueError("invalid rational") from exc


class Step(NamedTuple):
    target: str
    outputs: tuple
    costs: tuple


class Machine:
    """rows[state][choice] = (target, tuple of visible outputs, cost vector).

    A string output denotes a single event. An empty tuple is silent.
    Checkpoints mark entry into a state. A terminal state has a visible
    stop class and need not be a successfully completed checkpoint.
    """
    def __init__(self, initial, metrics, rows, *, checkpoints=None, terminal=None):
        _check(isinstance(rows,Mapping), "active states must be a mapping")
        self.checkpoints = dict(checkpoints or {})
        self.terminal = dict(terminal or {})
        self.states = set(rows) | self.terminal.keys()
        self.initial = initial
        _check(initial in self.states and all(type(s) is str for s in self.states)
               and not set(rows).intersection(self.terminal), "invalid states")
        _check(self.checkpoints.keys() <= self.states and
               all(type(x) is str and x for m in (self.checkpoints,self.terminal)
                   for x in m.values()), "invalid task or terminal names")
        _check(not isinstance(metrics,str), "metric names must be a sequence")
        self.metrics = tuple(metrics)
        _check(self.metrics and all(type(x) is str and x for x in self.metrics)
               and len(self.metrics)==len(set(self.metrics)), "invalid metric names")
        self.rows = {s:{} for s in self.states}
        for state,row in rows.items():
            _check(isinstance(row,Mapping) and row, "declare dead ends as terminals")
            for choice,(target,outputs,costs) in row.items():
                _check(type(choice) is str and target in self.states, "invalid choice or target")
                if type(outputs) is str:
                    outputs = (outputs,)
                _check(isinstance(outputs,(list,tuple)) and all(type(o) is str for o in outputs),
                       "ordered string outputs required")
                _check(isinstance(costs,(list,tuple)) and len(costs)==len(self.metrics),
                       "one cost per metric required")
                values = tuple(map(_number,costs))
                _check(all(q>=0 for q in values), "negative cost")
                self.rows[state][choice] = Step(target,tuple(outputs),values)


class _Arc(NamedTuple):
    source: tuple | None
    target: tuple
    origin: tuple
    action: str
    outputs: tuple
    left: tuple
    right: tuple

    def delta(self, i):
        return self.right[i]-self.left[i]


def _difference(left, right, pair):
    s,t = pair
    a,b = left.rows[s],right.rows[t]
    for field in ("terminal","checkpoints"):
        x,y = getattr(left,field).get(s),getattr(right,field).get(t)
        if x!=y:
            return dict(kind=field,left=x,right=y)
    if a.keys()!=b.keys():
        return dict(kind="choices",left=sorted(a),right=sorted(b))
    for key in sorted(a):
        if a[key].outputs!=b[key].outputs:
            return dict(kind="outputs",choice=key,left=list(a[key].outputs),
                        right=list(b[key].outputs))
    return None


class _Product:
    def __init__(self,left,right,tasks):
        _check(left.metrics==right.metrics, "different cost dimensions")
        self.metrics = left.metrics
        self.start = left.initial,right.initial
        self.access = {self.start:()}
        self.out = {}
        self.selected,self.marked,self.stops = set(),set(),set()
        self.mismatch = None
        queue = deque([self.start])
        while queue:
            pair = s,t = queue.popleft()
            if difference := _difference(left,right,pair):
                self.mismatch = dict(prefix=list(self.access[pair]),**difference)
                return
            if s in left.terminal:
                self.stops.add(pair)
            if s in left.checkpoints:
                self.marked.add(pair)
                if tasks is None or left.checkpoints[s] in tasks:
                    self.selected.add(pair)
            row = self.out[pair] = {}
            for key in sorted(left.rows[s]):
                x,y = left.rows[s][key],right.rows[t][key]
                target = x.target,y.target
                row[key] = _Arc(pair,target,pair,key,x.outputs,x.costs,y.costs)
                if target not in self.access:
                    self.access[target] = self.access[pair]+(key,)
                    queue.append(target)
        self.pairs = list(self.access)
        self.edges = [edge for row in self.out.values() for edge in row.values()]
        self.metadata = dict(
            pairs=[list(pair) for pair in self.pairs],
            unreachable=[sorted(m.states-{pair[i] for pair in self.pairs})
                         for i,m in enumerate((left,right))],
            unfinished_stops=[list(p) for p in self.pairs if p in self.stops and p not in self.selected])

    def walk(self,start,word):
        _check(type(word) is list, "expected a list of choices")
        path = []
        for action in word:
            _check(type(action) is str and action in self.out[start], "unavailable step")
            edge = self.out[start][action]
            path.append(edge)
            start = edge.target
        return tuple(path),start

    def restricted(self,kind):
        if kind=="silent":
            return [e for e in self.edges if not e.outputs
                    and e.target not in self.marked and e.target not in self.stops]
        return [e for e in self.edges if e.target not in self.selected]


def _actions(edges):
    return [e.action for e in edges]


def _progress(graph,kind):
    """Either a topological rank, or a reachable repeatable cycle."""
    out = {p:[] for p in graph.pairs}
    degree = dict.fromkeys(graph.pairs,0)
    for edge in graph.restricted(kind):
        out[edge.source].append(edge)
        degree[edge.target] += 1
    queue = deque(p for p,d in degree.items() if d==0)
    order = {}
    while queue:
        state = queue.popleft()
        order[state] = len(order)
        for edge in out[state]:
            degree[edge.target] -= 1
            if degree[edge.target]==0:
                queue.append(edge.target)
    if len(order)==len(graph.pairs):
        return dict(rank=[order[p] for p in graph.pairs])
    # Every remaining vertex has a predecessor in the remaining subgraph.
    incoming = {e.target:e for p in graph.pairs if p not in order for e in out[p]}
    state = next(iter(incoming))
    seen,path = {},[]
    while state not in seen:
        seen[state] = len(path)
        path.append(incoming[state])
        state = path[-1].source
    return dict(entry=list(graph.access[state]),cycle=_actions(reversed(path[seen[state]:])))


def _verify_progress(graph,kind,proof):
    edges = graph.restricted(kind)
    if "rank" in proof:
        values = proof["rank"]
        _check(set(proof)=={"rank"} and type(values) is list and
               all(type(k) is int for k in values) and len(values)==len(graph.pairs),
               "invalid progress ranks")
        rank = dict(zip(graph.pairs,values,strict=True))
        _check(all(rank[e.source]<rank[e.target] for e in edges), "cycle not excluded")
    else:
        _check(set(proof)=={"entry","cycle"}, "missing progress proof")
        _,start = graph.walk(graph.start,proof["entry"])
        path,end = graph.walk(start,proof["cycle"])
        _check(path and start==end and set(path)<=set(edges), "not a repeatable stall")


class _Tasks:
    """Use a fresh vertex None, duplicating the first edge of nonempty tasks."""
    def __init__(self,graph,mode):
        self.graph,self.mode = graph,mode
        goals = set(graph.pairs) if mode in ("prefix","anywhere") else graph.selected
        starts = {graph.start}
        if mode=="segments":
            starts |= graph.selected
        if mode=="anywhere":
            starts.update(graph.pairs)
        forward = {p:[] for p in [None,*graph.pairs]}
        reverse = {p:[] for p in graph.pairs}
        for edge in graph.edges:
            if edge.source in starts:
                forward[None].append(edge._replace(source=None))
            if mode!="segments" or edge.source not in graph.selected:
                forward[edge.source].append(edge)
        for edges in forward.values():
            for edge in edges:
                reverse[edge.target].append(edge)
        # Keep actual paths in both directions to turn a slack inequality
        # or a positive-cycle certificate into a concrete measured task.
        self.before = {None:()}
        queue = deque([None])
        while queue:
            state = queue.popleft()
            for edge in forward[state]:
                if edge.target not in self.before:
                    self.before[edge.target] = self.before[state]+(edge,)
                    queue.append(edge.target)
        self.finals = [p for p in graph.pairs if p in goals and p in self.before]
        self.after = {p:() for p in self.finals}
        queue = deque(self.finals)
        while queue:
            state = queue.popleft()
            for edge in reverse.get(state,()):
                if edge.source not in self.after:
                    self.after[edge.source] = (edge,)+self.after[state]
                    queue.append(edge.source)
        self.nodes = [p for p in forward if p in self.before and p in self.after]
        self.edges = [e for p in self.nodes for e in forward[p] if e.target in self.after]


def _totals(head,cycle,repeat,tail):
    def values(side):
        return [sum((getattr(e,side)[j] for e in head+tail),Q())+
                repeat*sum((getattr(e,side)[j] for e in cycle),Q())
                for j in range(len(head[0].left))]
    return values("left"),values("right")


def _witness(tasks,head,cycle=(),repeat=0,tail=()):
    left,right = _totals(head,cycle,repeat,tail)
    return dict(entry=list(tasks.graph.access[head[0].origin]),head=_actions(head),
                cycle=_actions(cycle),repeat=repeat,tail=_actions(tail),
                left=list(map(str,left)),right=list(map(str,right)))


def _check_task(tasks,proof,i,*,pump=False):
    graph = tasks.graph
    _check(set(proof)=={"entry","head","cycle","repeat","tail","left","right"},
           "invalid task witness")
    entry,begin = graph.walk(graph.start,proof["entry"])
    _check(not entry or tasks.mode=="anywhere" or (tasks.mode=="segments" and begin in graph.selected),
           "invalid cost reset")
    head,anchor = graph.walk(begin,proof["head"])
    cycle,back = graph.walk(anchor,proof["cycle"])
    tail,end = graph.walk(anchor,proof["tail"])
    n = proof["repeat"]
    _check(head and type(n) is int and anchor==back and end in tasks.finals,
           "invalid measured path")
    if tasks.mode=="segments":
        _check(not any(e.target in graph.selected for e in (head+cycle+tail)[:-1]),
               "witness crosses a completion")
    if pump:
        _check(n>0 and cycle and sum(e.delta(i) for e in cycle)>0, "missing positive cycle")
    else:
        _check(n==0 and not cycle and not tail, "unexpected cycle in finite witness")
    left,right = _totals(head,cycle,n,tail)
    _check(proof["left"]==list(map(str,left)) and proof["right"]==list(map(str,right)),
           "wrong paired costs")
    if pump and n>1:
        _check(right[i]-left[i]<=sum(e.delta(i) for e in cycle),
               "not the first positive repeat count")
    return right[i]-left[i]


def _unbounded(tasks,path,i):
    # An improving walk at iteration |V| has exactly |V| edges. Removing
    # any nonpositive repeated segment would contradict the previous bound.
    seen = {None:0}
    for j,edge in enumerate(path,1):
        if edge.target in seen:
            cut = seen[edge.target]
            head,cycle,tail = path[:cut],path[cut:j],tasks.after[edge.target]
            gain = sum(e.delta(i) for e in cycle)
            _check(gain>0, "nonpositive improving cycle")
            base = sum(e.delta(i) for e in head+tail)
            repeat = max(1,(-base)//gain+1)
            return dict(kind="unbounded",task=_witness(tasks,head,cycle,repeat,tail))
        seen[edge.target] = j
    raise ArithmeticError("missing cycle on a long improving walk")


def _strict_path(tasks,i,potential):
    for state in tasks.finals:
        if potential[state]<0:
            return tasks.before[state]
    for e in tasks.edges:
        if potential[e.target] > potential[e.source]+e.delta(i):
            return tasks.before[e.source]+(e,)+tasks.after[e.target]
    return None


def _unroll(path):
    result = []
    while path is not None:
        edge,path = path
        result.append(edge)
    return tuple(reversed(result))


def _bound(tasks,i):
    costs,paths = {None:Q()},{None:None}
    for _ in range(len(tasks.nodes)):
        old,previous = costs.copy(),paths.copy()
        changed = None
        for e in tasks.edges:
            if e.source not in old:
                continue
            value = old[e.source]+e.delta(i)
            if e.target not in costs or value>costs[e.target]:
                costs[e.target] = value
                paths[e.target] = (e,previous[e.source])
                changed = e.target
        if changed is None:
            break
    else:
        return _unbounded(tasks,_unroll(paths[changed]),i)
    worst = max(tasks.finals,key=costs.__getitem__)
    better = _strict_path(tasks,i,costs) if costs[worst]<=0 else None
    return dict(kind="bounded",potential=[str(costs[p]) for p in tasks.nodes],
                maximum=str(costs[worst]),task=_witness(tasks,_unroll(paths[worst])),
                saving=_witness(tasks,better) if better else None)


def _verify_bound(tasks,i,proof):
    """Check inequalities and attained bounds directly, without relaxation."""
    if proof.get("kind")=="unbounded":
        _check(set(proof)=={"kind","task"} and _check_task(tasks,proof["task"],i,pump=True)>0,
               "positive cycle witness does not exceed its budget")
        return "regression"
    _check(proof.get("kind")=="bounded" and
           set(proof)=={"kind","potential","maximum","task","saving"}, "invalid bound")
    values = proof["potential"]
    _check(type(values) is list and len(values)==len(tasks.nodes), "wrong potential domain")
    p = dict(zip(tasks.nodes,map(_number,values),strict=True))
    _check(p[None]==0, "nonzero starting budget")
    _check(all(p[e.target]>=p[e.source]+e.delta(i) for e in tasks.edges),
           "violated edge inequality")
    maximum = max(p[f] for f in tasks.finals)
    _check(str(maximum)==proof["maximum"] and _check_task(tasks,proof["task"],i)==maximum,
           "upper bound not attained")
    if maximum>0:
        _check(proof["saving"] is None, "unexpected savings claim")
        return "regression"
    if proof["saving"] is not None:
        _check(_check_task(tasks,proof["saving"],i)<0, "non-strict saving")
        return "dominates"
    _check(all(p[f]==0 for f in tasks.finals) and
           all(p[e.target]==p[e.source]+e.delta(i) for e in tasks.edges),
           "strict improvement omitted")
    return "equal"


def _scope(left,right,mode,checkpoints):
    _check(mode in ("prefix","complete","segments","anywhere"), "invalid task scope")
    if checkpoints is not None:
        _check(not isinstance(checkpoints,str), "expected a collection of checkpoint names")
        names = set(checkpoints)
        _check(names and names <= set(left.checkpoints.values()) | set(right.checkpoints.values()),
               "unknown checkpoint class")
        checkpoints = sorted(names)
    return dict(mode=mode,checkpoints=checkpoints,metrics=list(left.metrics))


def _verdict(results):
    if "regression" in results:
        return "regression"
    if "dominates" in results:
        return "dominates"
    return "equal"


def _domain(tasks):
    return [list(p) if p is not None else None for p in tasks.nodes]


def compare(left,right,*,mode="segments",checkpoints=None):
    """Check all aligned histories before evaluating any cost assertion.

    prefix uses every nonempty path from the initial pair. complete uses
    paths from the initial pair ending at a selected checkpoint. segments
    restarts cost at every selected checkpoint, checking each task separately.
    anywhere allows any reachable pair as the start and any nonempty length.
    """
    result = _scope(left,right,mode,checkpoints)
    graph = _Product(left,right,result["checkpoints"])
    if graph.mismatch is not None:
        return dict(result,verdict="mismatch",witness=graph.mismatch)
    tasks = _Tasks(graph,mode)
    result.update(product=graph.metadata,domain=_domain(tasks),
                  progress={k:_progress(graph,k) for k in ("silent","no_completion")})
    if not tasks.finals:
        return dict(result,verdict="empty",bounds={})
    bounds = {name:_bound(tasks,i) for i,name in enumerate(graph.metrics)}
    statuses = [("regression" if p["kind"]=="unbounded" or Q(p["maximum"])>0
                 else "dominates" if p["saving"] else "equal") for p in bounds.values()]
    return dict(result,verdict=_verdict(statuses),bounds=bounds)


def verify(left,right,proof,*,mode="segments",checkpoints=None):
    """Replay exact paths and check potentials, progress ranks and cost reset points."""
    scope = _scope(left,right,mode,checkpoints)
    _check(isinstance(proof,Mapping) and all(k in proof and proof[k]==v for k,v in scope.items()),
           "wrong proof scope")
    _check(left.metrics==right.metrics,"different cost dimensions")
    if proof.get("verdict")=="mismatch":
        _check(set(proof)==set(scope)|{"verdict","witness"}, "invalid mismatch report")
        evidence = proof["witness"]
        pair = left.initial,right.initial
        _check(type(evidence.get("prefix")) is list, "missing interaction prefix")
        for choice in evidence["prefix"]:
            s,t = pair
            _check(_difference(left,right,pair) is None and choice in left.rows[s],
                   "illegal common prefix")
            pair = left.rows[s][choice].target,right.rows[t][choice].target
        actual = _difference(left,right,pair)
        _check(actual and evidence==dict(actual,prefix=evidence["prefix"]), "unverified mismatch")
        return True
    _check(set(proof)==set(scope)|{"verdict","product","domain","progress","bounds"},
           "invalid report fields")
    graph = _Product(left,right,scope["checkpoints"])
    _check(graph.mismatch is None and proof["product"]==graph.metadata, "unaligned product")
    _check(set(proof["progress"])=={"silent","no_completion"}, "incomplete progress checks")
    for k,p in proof["progress"].items():
        _verify_progress(graph,k,p)
    tasks = _Tasks(graph,mode)
    _check(proof["domain"]==_domain(tasks), "omitted task states")
    bounds = proof["bounds"]
    if not tasks.finals:
        _check(bounds=={} and proof["verdict"]=="empty", "no completed task")
        return True
    _check(set(bounds)==set(graph.metrics), "unaccounted metric")
    statuses = [_verify_bound(tasks,i,bounds[k]) for i,k in enumerate(graph.metrics)]
    _check(proof["verdict"]==_verdict(statuses), "incorrect aggregate claim")
    return True


def _slack_masks(left,right,proof,mode,checkpoints):
    verify(left,right,proof,mode=mode,checkpoints=checkpoints)
    _check(proof["verdict"] in ("equal","dominates"), "nonempty safe task scope required")
    graph = _Product(left,right,proof["checkpoints"])
    tasks = _Tasks(graph,mode)
    potentials = [dict(zip(tasks.nodes,map(_number,proof["bounds"][name]["potential"]),strict=True))
                  for name in graph.metrics]
    slack = {e:sum(1<<i for i,p in enumerate(potentials)
                   if p[e.target]>p[e.source]+e.delta(i)) for e in tasks.edges}
    final = {f:sum(1<<i for i,p in enumerate(potentials) if p[f]<0) for f in tasks.finals}
    return tasks,slack,final,(1<<len(potentials))-1


def strict_together(left,right,proof,*,mode="segments",checkpoints=None):
    """Optional stronger question: is ONE task strictly better in every dimension?"""
    tasks,slack,final,full = _slack_masks(left,right,proof,mode,checkpoints)
    outgoing = {p:[] for p in tasks.nodes}
    for e in tasks.edges:
        outgoing[e.source].append(e)
    masks = {p:set() for p in tasks.nodes}
    masks[None].add(0)
    queue = deque([(None,0,None)])
    while queue:
        node,mask,path = queue.popleft()
        if node in final and (mask|final[node])==full:
            return dict(exists=True,task=_witness(tasks,_unroll(path)))
        for e in outgoing[node]:
            successor = mask|slack[e]
            if successor not in masks[e.target]:
                masks[e.target].add(successor)
                queue.append((e.target,successor,(e,path)))
    return dict(exists=False,closed=[sorted(masks[p]) for p in tasks.nodes])


def verify_together(left,right,proof,together,*,mode="segments",checkpoints=None):
    """Check a shared strict path or a closed invariant excluding every such path."""
    tasks,slack,final,full = _slack_masks(left,right,proof,mode,checkpoints)
    _check(type(together.get("exists")) is bool, "invalid strictness result")
    if together["exists"]:
        _check(set(together)=={"exists","task"} and
               all(_check_task(tasks,together["task"],i)<0 for i in range(len(left.metrics))),
               "task not strictly better in every dimension")
    else:
        _check(set(together)=={"exists","closed"} and len(together["closed"])==len(tasks.nodes),
               "wrong mask domains")
        masks = {}
        for p,values in zip(tasks.nodes,together["closed"],strict=True):
            _check(type(values) is list and all(type(v) is int and 0<=v<=full for v in values),
                   "invalid mask")
            masks[p] = set(values)
        _check(0 in masks[None], "missing initial mask")
        _check(all((v|slack[e]) in masks[e.target] for e in tasks.edges for v in masks[e.source]),
               "mask sets not closed")
        _check(all((v|final[f])!=full for f in final for v in masks[f]), "strict task not excluded")
    return True


def arithmetic_example(*,include_products=False):
    """Synthetic accounting boundaries for selected exact positive-root tasks."""
    if __package__:
        from .root_seed import solve
    else:
        from root_seed import solve

    metrics = ("divisions","products") if include_products else ("divisions",)
    def build(candidate):
        ready = {}
        rows = {"ready":ready}
        for n in (8,66048,(1<<63)-1):
            if candidate:
                result = tuple(solve(n))
                issue,finish = (1,4),(0,1)
            else:
                y,rounds = n//2,0
                while True:
                    total = y+n//y
                    half = total>>1
                    rounds += 1
                    if half>=y:
                        break
                    y = half
                result = (y,total,half)
                issue,finish = (0,0),(rounds,0)
            key = str(n)
            ready[key] = (key,("accepted",key),issue[:len(metrics)])
            rows[key] = {"return":("ready",tuple(map(str,result)),finish[:len(metrics)])}
        return Machine("ready",metrics,rows,checkpoints={"ready":"root"})
    return build(False),build(True)


def annual_example(baseline="A",root=None):
    """A finite ledger of matched records. No resampling or reuse after completion."""
    _check(baseline in ("A","R"), "expected original A or comparison R")
    root = Path(root) if root else Path(__file__).resolve().parents[1]
    fields = ("end","actions","decisions","effects","autosaves","game_log","errors","inputs","selections")
    choices = [{},{}]
    for year in (2307,2311):
        source = root/f"benchmarks/v25g-y{year}.json"
        data = json.loads(source.read_bytes(),parse_float=Q)
        _check(data["mode"]=="serialtime" and data["date"].startswith(str(year)),
               "wrong measurement scope")
        rows = {r["label"]:r for r in data["runs"]}
        _check(len(data["runs"])==len(rows)==6 and
               set(rows)=={m+i for m in "ARG" for i in "12"}, "incomplete annual pairs")
        for i in "12":
            for actions,version in zip(choices,(baseline,"G"),strict=True):
                row = rows[version+i]
                _check(row["image"]==data["products"][version], "wrong product")
                output = tuple(json.dumps(row[k],sort_keys=True,separators=(",",":")) for k in fields)
                actions[f"{year}/{i}"] = ("finished",output,(1000*row["seconds"],))
    return tuple(Machine("loaded",("elapsed_ms",),{"loaded":row},
                         terminal={"finished":"recorded"},checkpoints={"finished":"year"})
                 for row in choices)


def examples():
    return {"division_prefix":(*arithmetic_example(),"prefix"),
            "division_tasks":(*arithmetic_example(),"segments"),
            "division_and_products":(*arithmetic_example(include_products=True),"segments"),
            "four_G_minus_A":(*annual_example("A"),"complete"),
            "four_G_minus_R":(*annual_example("R"),"complete")}


def main():
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--certificates",action="store_true")
    group.add_argument("--verify",type=Path)
    args = parser.parse_args()
    cases = examples()
    if args.verify:
        proofs = json.loads(args.verify.read_bytes())
        _check(proofs.keys()==cases.keys(),"missing examples")
    else:
        proofs = {key:compare(a,b,mode=mode) for key,(a,b,mode) in cases.items()}
    summaries = {}
    for key,(a,b,mode) in cases.items():
        p = proofs[key]
        verify(a,b,p,mode=mode)
        summaries[key] = dict(scope=("four retained pairs only" if key.startswith("four_")
                                     else "synthetic arithmetic accounting"),
                              verdict=p["verdict"],mode=mode,
                              maxima={m:r.get("maximum","unbounded") for m,r in p["bounds"].items()})
    print(json.dumps(proofs if args.certificates else summaries,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
