"""Integer schedules for a fixed task DAG and dedicated nonpreemptive queues.

Each queue has one server. All predecessors must finish before a task can
enter its queue. Equal ready times and equal finish times use name order.
Wall time is a model input. A separate example uses archived CPU counts
only as numerical parameters of a counterfactual schedule.
"""
from collections import defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
from heapq import heappop, heappush
from itertools import groupby
import json
from pathlib import Path


def check(value, message):
    if not value:
        raise ValueError(message)


@dataclass(frozen=True)
class Task:
    resource: str
    duration: int
    after: tuple = ()
    release: int = 0
    output: str | None = None


def _validate(tasks):
    check(tasks and all(type(k) is str for k in tasks), "nonempty named task graph required")
    for k,t in tasks.items():
        check(isinstance(t,Task) and type(t.resource) is str and
              type(t.duration) is int and t.duration>0 and
              type(t.release) is int and t.release>=0, "invalid service or release time")
        check(type(t.after) is tuple and set(t.after)<=tasks.keys() and
              len(t.after)==len(set(t.after)) and k not in t.after, "invalid predecessors")
        check(t.output is None or type(t.output) is str, "invalid visible output")


def _fifo(tasks):
    """Compute actual enqueue order. Successors always become ready strictly later."""
    pending = {k:len(t.after) for k,t in tasks.items()}
    ready = {k:t.release for k,t in tasks.items()}
    children = defaultdict(list)
    heap = []
    for k,t in tasks.items():
        for p in t.after:
            children[p].append(k)
        if not pending[k]:
            heappush(heap,(ready[k],k))
    free,queues = defaultdict(int),defaultdict(list)
    while heap:
        at,k = heappop(heap)
        t = tasks[k]
        queues[t.resource].append(k)
        end = free[t.resource] = max(free[t.resource],at)+t.duration
        for child in children[k]:
            pending[child] -= 1
            ready[child] = max(ready[child],end)
            if not pending[child]:
                heappush(heap,(ready[child],child))
    check(sum(map(len,queues.values()))==len(tasks), "cyclic dependency")
    return dict(queues)


def _ordered(tasks,queues):
    """Topologically order the DAG with the chosen resource precedence edges."""
    check(set(queues)=={t.resource for t in tasks.values()}, "missing resource")
    before = {k:set(t.after) for k,t in tasks.items()}
    seen = set()
    for resource,row in queues.items():
        check(isinstance(row,(tuple,list)) and row, "invalid queue")
        for i,k in enumerate(row):
            check(k in tasks and k not in seen and tasks[k].resource==resource, "invalid queue member")
            seen.add(k)
            if i:
                before[k].add(row[i-1])
    check(seen==tasks.keys(), "incomplete queue order")
    pending = {k:len(pred) for k,pred in before.items()}
    children = defaultdict(list)
    order,heap = [],[]
    for k,pred in before.items():
        for p in pred:
            children[p].append(k)
        if not pred:
            heappush(heap,k)
    while heap:
        node = heappop(heap)
        order.append(node)
        for child in children[node]:
            pending[child] -= 1
            if not pending[child]:
                heappush(heap,child)
    check(len(order)==len(tasks), "cyclic resource or task precedence")
    return order,before


def _batches(finish):
    ordered = sorted(finish,key=lambda k:(finish[k],k))
    return [list(g) for _,g in groupby(ordered,key=finish.get)]


def _observation(tasks,batches,race):
    check(set(race)<=tasks.keys(), "unknown contender")
    ordered = [k for group in batches for k in group]
    winner = next((k for k in ordered if k in race),None)
    return dict(winner=winner,visible=[[k,tasks[k].output] for k in ordered if tasks[k].output is not None])


def schedule(tasks, *, queues=None, race=()):
    """Return an earliest-start schedule and a critical path. None selects FIFO."""
    _validate(tasks)
    queues = _fifo(tasks) if queues is None else {k:list(v) for k,v in queues.items()}
    order,before = _ordered(tasks,queues)
    ready,start,finish = {},{},{}
    for k in order:
        t = tasks[k]
        ready[k] = max([t.release]+[finish[p] for p in t.after])
        start[k] = max([t.release]+[finish[p] for p in before[k]])
        finish[k] = start[k]+t.duration
    batches = _batches(finish)
    k = batches[-1][0]
    path = [k]
    while start[k]!=tasks[k].release:
        k = min(p for p in before[k] if finish[p]==start[k])
        path.append(k)
    return dict(queues=queues,ready=ready,start=start,finish=finish,batches=batches,
                makespan=max(finish.values()),critical=path[::-1],
                **_observation(tasks,batches,race))


def compare(tasks,durations,*,queues=None,race=()):
    """Only declared service times change. Winner selection cancels no work."""
    check(durations.keys()<=tasks.keys(),"unknown duration")
    changed = {k:replace(t,duration=durations.get(k,t.duration)) for k,t in tasks.items()}
    a = schedule(tasks,queues=queues,race=race)
    b = schedule(changed,queues=queues,race=race)
    shorter = all(changed[k].duration<=t.duration for k,t in tasks.items())
    same = a["queues"]==b["queues"]
    strict = None
    if shorter and same:
        # A longest path can also start at an internal release constraint.
        order,before = _ordered(tasks,a["queues"])
        unchanged = set()
        for k in order:
            if tasks[k].duration==changed[k].duration and (
                    tasks[k].release==a["start"][k] or
                    any(p in unchanged and a["finish"][p]==a["start"][k] for p in before[k])):
                unchanged.add(k)
        strict = unchanged.isdisjoint(a["batches"][-1])
        check(strict==(b["makespan"]<a["makespan"]) and
              all(b["finish"][k]<=a["finish"][k] for k in tasks), "critical path invariant")
    return dict(original=a,trial=b,change=b["makespan"]-a["makespan"],
                same_queues=same,shorter_only=shorter,all_critical_paths_shortened=strict,
                same_visible=a["visible"]==b["visible"],same_winner=a["winner"]==b["winner"])


def _maximum(forms):
    # [c,a] means max(c, x+a), with None representing minus infinity.
    return [max((v for v in column if v is not None),default=None)
            for column in zip(*forms,strict=True)]


def _time(form,x):
    return max(v+i*x for i,v in enumerate(form) if v is not None)


def _forms(tasks,queues,variable):
    order,before = _ordered(tasks,queues)
    ready,finish = {},{}
    for k in order:
        t = tasks[k]
        ready[k] = _maximum([[t.release,None]]+[finish[p] for p in t.after])
        start = _maximum([[t.release,None]]+[finish[p] for p in before[k]])
        if k==variable:
            check(start[1] is None, "variable on its own dependency path")
            finish[k] = [None,start[0]]
        else:
            finish[k] = [None if z is None else z+t.duration for z in start]
    return dict(ready=ready,finish=finish,makespan=_maximum(list(finish.values())))


def _matches(cell,x,fifo):
    if fifo:
        ready = {k:_time(form,x) for k,form in cell["ready"].items()}
        if any(row!=sorted(row,key=lambda k:(ready[k],k)) for row in cell["queues"].values()):
            return False
    return _batches({k:_time(form,x) for k,form in cell["finish"].items()})==cell["batches"]


def profile(tasks,variable,low,high,*,queues=None):
    """Partition an inclusive integer duration interval into maximal schedule cells."""
    _validate(tasks)
    check(variable in tasks and type(low) is type(high) is int and 1<=low<=high,
          "invalid duration range")
    cells = []
    x = low
    while x<=high:
        current = dict(tasks)
        current[variable] = replace(tasks[variable],duration=x)
        result = schedule(current,queues=queues)
        cell = dict(queues=result["queues"],batches=result["batches"],
                    **_forms(tasks,result["queues"],variable))
        # On fixed queues each pair of event times has monotone difference.
        # The conjunction of the starting order tests holds on one interval.
        left,right = x,high+1
        while right-left>1:
            middle = (left+right)//2
            if _matches(cell,middle,queues is None):
                left = middle
            else:
                right = middle
        cells.append(dict(cell,span=[x,right]))
        x = right
    return dict(variable=variable,domain=[low,high+1],fifo=queues is None,cells=cells)


def verify(tasks,variable,low,high,proof,*,queues=None):
    """Check a supplied interval certificate without searching for any cuts."""
    _validate(tasks)
    check(variable in tasks and type(low) is type(high) is int and 0<low<=high and
          proof["variable"]==variable and proof["domain"]==[low,high+1] and
          proof["fifo"] is (queues is None), "different schedule scope")
    previous = None
    cursor = low
    for cell in proof["cells"]:
        a,b = cell["span"]
        check(type(a) is type(b) is int and a==cursor<b<=high+1,"gap or overlap")
        order = cell["queues"]
        if queues is not None:
            check(order=={k:list(v) for k,v in queues.items()},"fixed order changed")
        signature = (order,cell["batches"])
        check(signature!=previous,"unnecessary cut")
        previous = signature
        for name,form in _forms(tasks,order,variable).items():
            check(form==cell[name],"wrong affine maximum")
        for x in (a,b-1):
            current = dict(tasks)
            current[variable] = replace(tasks[variable],duration=x)
            actual = schedule(current,queues=order)
            if queues is None:
                for row in order.values():
                    check(row==sorted(row,key=lambda k:(actual["ready"][k],k)),
                          "wrong FIFO order")
            check(actual["batches"]==cell["batches"], "changed completion order")
            for key in ("ready","finish"):
                check(all(actual[key][k]==_time(cell[key][k],x) for k in tasks),
                      "wrong event time")
            check(actual["makespan"]==_time(cell["makespan"],x),"wrong makespan")
        cursor = b
    check(cursor==high+1,"missing certificate suffix")
    return True


def _append(intervals,a,b):
    if a<b:
        if intervals and intervals[-1][1]==a:
            intervals[-1][1] = b
        else:
            intervals.append([a,b])


def safe_ranges(tasks,variable,low,high,proof,*,queues=None,race=()):
    """Exact ranges relative to the given baseline duration and selected outputs."""
    verify(tasks,variable,low,high,proof,queues=queues)
    base = schedule(tasks,queues=queues,race=race)
    result = dict(same_queues=[],same_visible=[],same_winner=[],no_later=[],safe=[],strict=[])
    for cell in proof["cells"]:
        a,b = cell["span"]
        same = _observation(tasks,cell["batches"],race)
        matches = {k:same[k]==base[k] for k in same}
        for key,ok in dict(matches,queues=cell["queues"]==base["queues"]).items():
            if ok:
                _append(result["same_"+key],a,b)
        const,offset = cell["makespan"]
        for key,limit in (("no_later",base["makespan"]),("strict",base["makespan"]-1)):
            if const is not None and const>limit:
                continue
            stop = min(b,limit-offset+1) if offset is not None else b
            if key=="no_later":
                _append(result[key],a,stop)
            if all(matches.values()):
                _append(result["safe" if key=="no_later" else key],a,stop)
    return result


def example(x,r):
    """Two independent arrivals, two competing commits, one long downstream task."""
    return {"motion":Task("left",x),
            "peer":Task("right",r),
            "commit-motion":Task("queue",r,("motion",),output="M"),
            "commit-peer":Task("queue",r,("peer",),output="P"),
            "tail":Task("downstream",2*r,("commit-peer",))}


RACE = ("commit-motion","commit-peer")


def reversal(old,new,jitter=0):
    """All positive integer thresholds strictly inside the arrival gap that
    also make FIFO completion strictly later for every duration in both boxes.
    """
    a,b = old
    c,d = new
    check(all(type(v) is int for v in (a,b,c,d,jitter)) and
          0<=jitter<min(a,c) and a<=b and c<=d,"invalid uncertainty box")
    first = max(d+jitter+1,(b-c+2*jitter)//3+1)
    last = a-jitter
    return [first,last] if first<last else []


def observer_bounds(old,new):
    """Sharp limits over all pairings of two lists with known count, min and max."""
    a,b = old["min_ns"],old["max_ns"]
    c,d = new["min_ns"],new["max_ns"]
    n = old["count"]
    check(n==new["count"] and type(n) is int and n>=2 and
          all(type(x) is int for x in (a,b,c,d)) and 0<=a<=b and 0<=c<=d,
          "invalid observed extrema")
    return dict(old=[a,b],new=[c,d],count=n,
                min_delta=[c-b,min(c-a,d-b)],max_delta=[max(c-a,d-b),d-a],
                total_delta=[(n-1)*(c-b)+d-a,(n-1)*(d-a)+c-b])


ROOT = Path(__file__).resolve().parents[1]
FILES = ("evidence/proof-v28m.json","benchmarks/trig_fourth2_proof.json",
         "benchmarks/trig_fourth2_measurements.json","evidence/v26-control.json",
         "evidence/v28m-control.json","evidence/clock-observations.json",
         "evidence/task-completion.json")


def _observers(ra,m,products):
    result = {}
    check(ra.keys()==m.keys() and len(ra)==4,"missing controlled year")
    for date in ra:
        controls,delays,histories = [],[],set()
        for group,product in ((ra[date],products[0]),(m[date],products[1])):
            observer = group["observer"]
            check(group["mode"]=="serialai" and group["images"][product]=="C"
                  and observer["requested_ms"]==125 and observer["day_mod_30"]==0
                  and observer["tick"]==1 and group["pairs"][0]["observations_equal"],
                  "inconsistent observation protocol")
            for run in group["runs"]:
                tag = run["tag"]
                histories.add(run["history"])
                wait = observer["runs"][tag]
                check(wait["count"]==12,"missing monthly observations")
                if run["role"]=="B":
                    controls.append((tag,wait))
                else:
                    check(run["role"]=="C","invalid candidate role")
                    delays.append(wait)
        check(len(histories)==1 and len(controls)==2 and controls[0]==controls[1]
              and len(delays)==2,"mismatched year records")
        result[date] = dict(observer_bounds(*delays),history=histories.pop())
    return result


def _requests(clock):
    """Only differences between elapsed-time intervals, without a common wall epoch."""
    base = clock["times"]["A"]
    result = {}
    for name in ("B","E","S"):
        other = clock["times"][name]
        check(clock["matches"]["A"+name]["equal"] and base["ticks"]==other["ticks"]
              and base["seconds"]==other["seconds"],"mismatched request stream")
        early,late = {},{}
        for i,((a,b),(c,d)) in enumerate(zip(base["windows"],other["windows"],strict=True)):
            check(0<=a<=b and 0<=c<=d,"invalid request bounds")
            if d+1<a:
                early[str(i)] = [d+1,a]
            if b+1<c:
                late[str(i)] = [b+1,c]
        result[name] = dict(earlier=early,later=late,requests=len(base["windows"]))
    return result


def _samples(data):
    setup = data["setup"]
    orders = setup["registration"]["order"]
    check(len(data["records"])==128 and len(orders)==8,"incomplete motion batches")
    groups = {g:{k:[None]*8 for k in "ORDW"} for t in setup["trials"].values() for g in t["groups"]}
    for record in data["records"]:
        role,round_id = record["role"],record["round"]
        trial = setup["trials"][record["cohort"]]
        check(0<=round_id<8 and orders[round_id][record["position"]]==role and
              set(record["groups"])==set(trial["groups"]),"incorrect round or cohort")
        for name,expected in zip(trial["groups"],trial["work"],strict=True):
            value = record["groups"][name]
            check([value["calls"],value["check"]]==expected and type(value["ns"]) is int
                  and value["ns"]>0 and groups[name][role][round_id] is None,
                  "different work or duplicate batch")
            groups[name][role][round_id] = value["ns"]
    check(len(groups)==21 and all(all(times) for rows in groups.values() for times in rows.values()),
          "missing motion samples")
    return groups


def _batch_cases(samples):
    results = {}
    for k in ("O","R"):
        strict = {}
        faster = 0
        for name,row in samples.items():
            faster += sum(x<y for x,y in zip(row["W"],row[k],strict=True))
            lo,hi = max(row["W"])+1,min(row[k])
            if lo<hi:
                strict[name] = [lo,hi]
        results[k] = dict(faster_pairs=faster,strict_separators=strict)
    return results


def report():
    raw = [(ROOT/p).read_bytes() for p in FILES]
    proof,fixtures,data,ra,m,clock,protocol = map(json.loads,raw)
    identifier = sha256(raw[1]).hexdigest()
    check(proof["evidence"]["trig_fourth2_proof.json"]==identifier==
          data["setup"]["registration"]["proof"] and data["setup"]["programs"]==fixtures["programs"]
          and proof["fixture"]["regular"]["binary_sha256"]==fixtures["programs"]["W"]["program"]
          and proof["fixture"]["regular"]["image_sha256"]==proof["product"],
          "wrong M fixture or benchmark")
    check(protocol["controls"]["accepts"]["released"] and
          protocol["controls"]["last_drop_without_claim"]==[0,3],"task lifetime control")
    observed = _observers(ra["RA"],m["M"],(fixtures["images"]["v25ra"],proof["product"]))
    samples = _samples(data)
    live = data["setup"]["trials"]["live"]
    names = ["tick31_all","tick1801_all","tick3451_all"]
    check(all(live["work"][live["groups"].index(name)][0]==131072 for name in names),
          "unequal live batch sizes")
    values = {k:[t for name in names for t in samples[name][k]] for k in "ORW"}
    ranges = {k:[min(v),max(v)] for k,v in values.items()}
    a,b = min(values["O"]+values["R"]),max(values["O"]+values["R"])
    c,d = ranges["W"]
    feasible = reversal((a,b),(c,d))
    check(feasible,"no common reversal interval")
    j = min(a-1,c-1,(a-d-2)//2,(3*a-b+c-4)//5)
    robust = reversal((a,b),(c,d),j)
    check(robust and not reversal((a,b),(c,d),j+1),"non-maximal uncertainty radius")
    r = robust[0]
    deltas = {}
    for role in ("O","R"):
        differences = []
        for old,new in zip(values[role],values["W"],strict=True):
            result = compare(example(old,r),{"motion":new},race=RACE)
            check(not result["same_winner"] and not result["same_visible"] and
                  result["change"]==min(new,3*r+new-old)>0,"counterfactual not reproduced")
            differences.append(result["change"])
        deltas[role] = [min(differences),max(differences)]
    tasks = example(a,r)
    certificate = profile(tasks,"motion",1,b)
    safe = safe_ranges(tasks,"motion",1,b,certificate,race=RACE)
    fixed = schedule(tasks)["queues"]
    pinned = profile(tasks,"motion",1,b,queues=fixed)
    safe_fixed = safe_ranges(tasks,"motion",1,b,pinned,queues=fixed,race=RACE)
    return dict(sources={p:sha256(data).hexdigest() for p,data in zip(FILES,raw,strict=True)},
                observed=dict(monthly_waits=observed,requests=_requests(clock),
                              batch_cpu_ns=ranges,groups=_batch_cases(samples)),
                synthetic=dict(thresholds=feasible,max_jitter=j,robust=robust,threshold=r,
                               fifo_change=deltas,base=a,fifo=certificate,fixed=pinned,
                               ranges=safe,fixed_ranges=safe_fixed))


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args = parser.parse_args()
    text = json.dumps(report(),ensure_ascii=False,sort_keys=True,indent=1)+"\n"
    if args.check:
        check((ROOT/"evidence/critical-schedule.json").read_text()==text,"receipt differs")
    else:
        print(text,end="")
