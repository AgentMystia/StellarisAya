"""Read only frozen traces. Reconstruct the work before contrasting the timings."""
from argparse import ArgumentParser
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from patcher import ORIGINAL, V21B
from verification.root_flow import require
from . import economy_dual_zero as zero,economy_dual_parity as parity,economy_dual_map as mapped


ROOT=Path(__file__).resolve().parents[1]
TRIALS={
    "ZP":("zero",zero,"ff59c34dfd062129fbeeb3cc4b0f75cc14618dbdcdc4e88f8c467908b1ee89fc"),
    "FT":("parity",parity,"5b8e3d8b91befdbc4de4cd5fc01e3c505d10f1332ec94e3dd48ac795e310af5d"),
    "ML":("map",mapped,"56d12a87de1de063d795a692df8a93c7de2bdeb48c80df493d6f4f88e0625f78"),
}
SITES=("category","resource")
SHAPES=("miss","first","last","mixed")
SLOTS=("ORAB","RBOA","BARO","AOBR","RBOA","ORAB","AOBR","BARO")
HOT=(108,211,212,213,337)
MASK=(1<<32)-1


def digest(data):
    return sha256(data).hexdigest()


@lru_cache(maxsize=None)
def queries(n,shape):
    """Reproduce ordered_scan.c, including the 32 unused position draws."""
    distribution=SHAPES.index(shape)
    rng=27144646^(n<<8)^distribution
    def draw():
        nonlocal rng
        rng^=(rng<<13)&MASK
        rng^=rng>>17
        rng^=(rng<<5)&MASK
        return rng
    def position():
        if not n or distribution==0:
            return n
        if distribution==1:
            return 0
        if distribution==2:
            return n-1
        return draw()%n if draw()&1 else n
    for _ in range(32):
        position()
    return tuple((draw()%32,position()) for _ in range(1024))


@lru_cache(maxsize=None)
def expected(label):
    site,shape,size,*tags=label.split("/")
    require(site in SITES and (not tags or len(tags)==1 and tags[0] in zero.TAGS),"input",label)
    n=int(size)
    factor=16 if shape=="first" or n<16 else n
    reps=1+512//factor
    positive=not tags or tags[0] not in ("min","negative","zero")
    positions=queries(n,shape)
    called=[index for _,index in positions if positive and index<n]
    calls=len(called)*reps
    absent=1024-len(called)
    total=(sum(0x10300+i for i in called)+absent*0x25f)*reps
    read=sum(min(i+1,n) for _,i in positions)*reps
    return (1024*reps,total,calls),read


def plan_identity(plan,roles):
    require(plan["cpu"]==31 and plan["work"]==512 and plan["batches"]==["ordinary","amounts"],"work")
    trans=str.maketrans(roles,"AB")
    require(tuple(row.translate(trans) for row in plan["order"])==SLOTS,"round, slot or predecessor")
    shared={}
    for batch in plan["batches"]:
        group=plan[batch]
        cases=plan["cases"][batch]
        require(len(cases)==len(set(cases))==(416 if batch=="ordinary" else 480),"case count")
        for label,actual in zip(cases,group["answers"],strict=True):
            require(tuple(actual)==expected(label)[0],"query count, output or callbacks",label)
        shared[batch]=dict(cases=cases,answers=group["answers"],
                           baselines={s:{k:group[s][k] for k in "OR"} for s in ("dry","timed")})
    return shared


class Trial:
    def __init__(self,roles):
        name,reader,required=TRIALS[roles]
        filename=f"economy-dual-{name}.json"
        source=(ROOT/"benchmarks"/filename).read_bytes()
        require(digest(source)==required,"modified archive",filename)
        data=json.loads(source)
        plan=data["plan"]
        self.roles=roles
        self.identity=plan_identity(plan,roles)
        proof=(ROOT/"evidence"/filename).read_bytes()
        require(digest(proof)==plan["proof"],"proof mismatch")
        records=json.loads(proof)
        require(records["original"]==ORIGINAL,"different original")
        layouts=[records["entries"][k]["layout"] for k in roles]
        same=[name for name in SITES if layouts[0]["econ_"+name]==layouts[1]["econ_"+name]]
        require(same==(["category"] if roles in ("ZP","FT") else []),"fragment controls")
        report=reader.summarize(data)
        self.details=dict(result=required,proof=digest(proof),same_fragment=same,counts={})
        self.ns={}
        for batch,rows in report.items():
            totals={}
            timed={}
            for run in data["runs"]:
                if run["mode"]!=batch:
                    continue
                item=timed.setdefault(run["key"],[])
                require(run["round"]==len(item) and
                        plan["order"][run["round"]][run["slot"]]==run["key"],"misordered")
                item.append(run["ns"])
            require(all(len(r)==8 for r in timed.values()),"incomplete trial")
            for i,label in enumerate(plan["cases"][batch]):
                group=self.ns[label]={k:tuple(r[i] for r in rounds) for k,rounds in timed.items()}
                for candidate in roles:
                    for control in "OR":
                        x,y=group[candidate],group[control]
                        pct=[100*(a/b-1) for a,b in zip(x,y,strict=True)]
                        bound=max(100*(max(v)-min(v))/median(v) for v in (x,y))
                        direction="mixed"
                        if abs(median(pct))>bound:
                            if min(pct)>0:
                                direction="slower"
                            if max(pct)<0:
                                direction="faster"
                        pair=rows[label]["pairs"][candidate+"/"+control]
                        require(pct==pair["changes"] and direction==pair["direction"] and
                                median(pct)==pair["pct"],"different archived reduction",label)
                        kind=label.split("/")[0]+"/"+candidate+"/"+control
                        counter=totals.setdefault(kind,Counter())
                        counter[direction]+=1
                        counter["warnings"]+=int(sum(v>0 for v in pct)>=7)
            self.details["counts"][batch]=totals

    def per_call(self,label,role):
        count=expected(label)[0][0]
        return tuple(n/count for n in self.ns[label][role])

    def delta(self,label,role,control="O"):
        return subtract(self.per_call(label,role),self.per_call(label,control))

    def task(self,label):
        answer,reads=expected(label)
        return dict(work=answer[0],total=answer[1],callbacks=answer[2],key_reads=reads,
                    rounds_ns=self.ns[label],ns_per_call={k:rounded(self.per_call(label,k)) for k in self.ns[label]})


def subtract(x,y):
    return tuple(a-b for a,b in zip(x,y,strict=True))


def rounded(seq):
    return [round(x,6) for x in seq]


def summarize(series):
    rows=list(series)
    require(rows and all(len(r)==8 for r in rows),"missing round")
    values=[median(items) for items in zip(*rows,strict=True)]
    return dict(tasks=len(rows),positive_pairs=sum(x>0 for row in rows for x in row),
                rounds=rounded(values),median=round(median(values),6),
                lo=round(min(values),6),hi=round(max(values),6),positive=sum(x>0 for x in values))


def archive():
    trials={name:Trial(name) for name in TRIALS}
    require(trials["ZP"].identity==trials["FT"].identity==trials["ML"].identity,
            "different input, outputs or O/R programs")
    return trials


def live_lengths(archive,trace,inputs):
    """Only use the pinned, previously decoded four-row group points."""
    require(archive["image"]==V21B and digest(trace)==archive["raw"] and
            digest(inputs)==archive["positions"],"different sample")
    lines=trace.decode().splitlines()
    header=lines[0].split()[1:]
    meta=dict(zip(header[::2],header[1::2],strict=True))
    require(meta["lost"]=="0" and int(meta["period_ns"])==archive["sample_period_ns"],"incomplete profile")
    available=Counter()
    for row in lines[1:]:
        if row.startswith("#"):
            continue
        _,tid,image,pc=row.split("\t")
        if tid==meta["pid"] and image=="main":
            available[int(pc,16)]+=1
    intervals={"econ_category":(0x59101a3,0x59101d0),"econ_resource":(0x591021e,0x5910240)}
    groups={key:Counter() for key in intervals}
    used=Counter()
    for row in inputs.decode().splitlines():
        site,phase,address,n,pos=row.split()
        if phase!="group" or site not in intervals:
            continue
        lo,hi=intervals[site]
        pc=int(address,16)
        require(lo<=pc<=hi and 0<=int(pos)<=int(n)<=0x7fffffff,"wrong sampling point")
        used[pc]+=1
        groups[site][n]+=1
    require(not used-available and all(sum(freq.values())==archive["phases"][name]["group"] and
                                      sorted(map(int,freq))==list(HOT) for name,freq in groups.items()),
            "duplicated or missing point")
    return dict(image=V21B,period_ns=int(meta["period_ns"]),positions=digest(inputs),groups=groups)


def local_profile():
    folder=ROOT.parent/"build/static-recompile/live/eq02pUI"
    index=json.loads((ROOT/"evidence/v21b-ui-profile.json").read_bytes())
    identity=json.loads((folder/"identity.json").read_bytes())
    require(identity["image"]==V21B and identity["save"]==index["save"] and
            identity["date"]=="2310.03.25" and len(json.loads((folder/"full.select.json").read_bytes()))==65,
            "wrong selection")
    return live_lengths(index,(folder/"full.tsv").read_bytes(),(folder/"full.tsv.inputs").read_bytes())


def short(trial,site,role):
    def differences():
        for n in range(2,16):
            a,b=f"{site}/last/{n}",f"{site}/first/{n}"
            require(expected(a)[0][::2]==expected(b)[0][::2],"unmatched work or calls")
            yield subtract(trial.delta(a,role),trial.delta(b,role))
    return summarize(differences())


def delay(n):
    remaining=n-1
    k=0
    while remaining>k and ((4*(remaining-k))&255).bit_count()%2:
        k+=1
    return k


def paired(trial,site,shape,lengths):
    a,b=trial.roles
    return summarize(trial.delta(f"{site}/{shape}/{n}",a,b) for n in lengths)


def amount(trial,site,role,shape,above):
    probes,reference=(("over","max"),("one","below","limit")) if above else (("min","negative"),("zero",))
    def differences():
        for n in zero.SELECTED:
            tasks={k:f"{site}/{shape}/{n}/{k}" for k in (*probes,*reference)}
            require(len({expected(t) for t in tasks.values()})==1,"different outputs or reads")
            def means(keys):
                rows=[trial.delta(tasks[k],role) for k in keys]
                return [sum(column)/len(column) for column in zip(*rows,strict=True)]
            yield subtract(means(probes),means(reference))
    return summarize(differences())


def scatter(trial,label,role):
    task=trial.ns[label]
    a,b=task[role],task["O"]
    ratios=[100*(x/y-1) for x,y in zip(a,b,strict=True)]
    change=median(ratios)
    ranges={k:100*(max(task[k])-min(task[k]))/median(task[k]) for k in (role,"O")}
    blockers=[k for k,v in ranges.items() if v>=abs(change)]
    if min(ratios)<=0<=max(ratios):
        blockers.append("sign")
    return dict(pct=round(change,4),slower=sum(x>0 for x in ratios),blocked=blockers,
                spread_pct={k:round(v,4) for k,v in ranges.items()})


def occupancy(trial,site,role):
    """Relative to the role's own eight-round median of this exact input."""
    groups={d:[f"{site}/{d}/{n}" for n in zero.LENGTHS["ordinary"] if n>=32] for d in SHAPES}
    groups["short"]=[f"{site}/{d}/{n}" for n in range(32) for d in SHAPES]
    out={}
    for kind,labels in groups.items():
        tasks=[trial.ns[label][role] for label in labels]
        slowest=Counter()
        for values in tasks:
            if values.count(max(values))==1:
                slowest[values.index(max(values))]+=1
        stats=summarize([[v/median(values) for v in values] for values in tasks])
        out[kind]=dict(round_factors=stats["rounds"],max_counts=[slowest[i] for i in range(8)],
                       ties=len(tasks)-sum(slowest.values()),tasks=len(tasks))
    return out


def first_by_process(trial,site,role,sections):
    """Every positive first-hit case runs the same query count and callback count."""
    row={}
    for section,lengths in sections.items():
        samples=[trial.per_call(f"{site}/first/{n}",role) for n in lengths]
        row[section]=rounded(median(series) for series in zip(*samples,strict=True))
    schedule=[s.translate(str.maketrans("AB",trial.roles)) for s in SLOTS]
    row["slot"]=[order.index(role)+1 for order in schedule]
    row["previous"]=[order[k-2] if k>1 else "-" for order,k in zip(schedule,row["slot"],strict=True)]
    return row


def controls(trial):
    require(trial.details["same_fragment"]==["category"],"different fragments")
    a,b=trial.roles
    out={}
    for label,work in trial.ns.items():
        if not label.startswith("category/"):
            continue
        kind="ordinary" if label.count("/")==2 else "amounts"
        x,y=work[a],work[b]
        ratios=[100*(p/q-1) for p,q in zip(x,y,strict=True)]
        bound=100*max((max(v)-min(v))/median(v) for v in (x,y))
        counters=out.setdefault(kind,Counter())
        counters["tasks"]+=1
        counters["at_least_seven_a_slower"]+=sum(v>0 for v in ratios)>=7
        counters["at_least_seven_b_slower"]+=sum(v<0 for v in ratios)>=7
        counters["clear_a_slower"]+=min(ratios)>0 and median(ratios)>bound
        counters["clear_b_slower"]+=max(ratios)<0 and -median(ratios)>bound
    return out


def shared_losses(trials):
    """Same input, both arms above their own original preregistered limit."""
    counts=Counter()
    out={}
    for name,trial in trials.items():
        losses=[]
        for label in trial.ns:
            values=[scatter(trial,label,k) for k in name]
            if all(v["slower"]==8 and not v["blocked"] for v in values):
                costs={k:round(median(trial.delta(label,k)),6) for k in name}
                losses.append(dict(task=label,ns=costs,smaller=min(costs.values())))
                counts[label]+=1
        out[name]=sorted(losses,key=lambda item:(-item["smaller"],item["task"]))
    out["across_trials"]={task:n for task,n in counts.items() if n>1}
    return out


def report(trials):
    lengths=zero.LENGTHS["ordinary"]
    sections={"both_short":[n for n in lengths if 1<=n<=31],
              "split":[n for n in lengths if 31<n<=127],
              "both_long":[n for n in lengths if n>127]}
    require(all(expected(f"category/first/{n}")==expected("category/first/1") for n in lengths if n),
            "different positive first tasks")
    result=dict(units="ns/call unless labelled",rounds=8,inputs=896,samples=local_profile(),
                identity={name:x.details for name,x in trials.items()},
                same_length={},threshold={},pf={},price={},tails={},ordinary_rounds={},
                first_by_process={},same_order=[[1,6],[2,5],[3,8],[4,7]],
                controls={name:controls(trials[name]) for name in ("ZP","FT")},
                shared_losses=shared_losses(trials))
    require(all(SLOTS[a-1]==SLOTS[b-1] for a,b in result["same_order"]),"changed duplicate order")
    for name,trial in trials.items():
        for site in SITES:
            for role in trial.roles:
                key=f"{site}/{role}"
                result["same_length"][key]=short(trial,site,role)
                result["price"][key]={shape:{"negative_minus_zero":amount(trial,site,role,shape,False),
                                            "above_minus_legal":amount(trial,site,role,shape,True)}
                                      for shape in ("first","last","mixed")}
            for role in "OR"+name:
                result["ordinary_rounds"][f"{name}/{site}/{role}"]=occupancy(trial,site,role)
                result["first_by_process"][f"{name}/{site}/{role}"]=first_by_process(trial,site,role,sections)
            for shape in SHAPES:
                label=f"{site}/{shape}/337"
                result["tails"][f"{name}/{site}/{shape}"]=trial.task(label)|dict(
                    checks={k:scatter(trial,label,k) for k in name})
    for site in SITES:
        for shape in ("first","miss","last","mixed"):
            for k in range(3):
                selected=[n for n in range(4,34) if delay(n)==k]
                result["pf"][f"{site}/{shape}/{k}"]=paired(trials["FT"],site,shape,selected)
            for section,selected in sections.items():
                stats=result["threshold"][f"{site}/{shape}/{section}"]={}
                for a,b in ("ML","MO","LO"):
                    stats[a+"-"+b]=summarize(trials["ML"].delta(f"{site}/{shape}/{n}",a,b) for n in selected)
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--task",help="for example resource/first/337 or category/last/31/over")
    args=parser.parse_args()
    trials=archive()
    out={name:t.task(args.task) for name,t in trials.items()} if args.task else report(trials)
    print(json.dumps(out,sort_keys=True,indent=1,ensure_ascii=False))
