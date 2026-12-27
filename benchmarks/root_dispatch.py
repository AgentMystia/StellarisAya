"""Cross the three registered preambles with O/V/G/J and six caller orders."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from typing import Callable

from patcher import ORIGINAL, RELEASE, guarded_roots, root_dispatch
from verification import piecewise_native, guarded_seed
from verification.root_flow import LOOPS, require
from . import compact_roots as bench, root_order as calls


HERE = Path(__file__).resolve().parent
PLAN = HERE/"root_dispatch_plan.zh-CN.md"
PROOF = HERE.parent/"verification/dispatch_evidence.json"
G = HERE.parent/"verification/guarded_evidence.json"
IMAGES = dict(stock=ORIGINAL,v9=RELEASE,guarded=guarded_roots.EXPECTED,dispatch=root_dispatch.EXPECTED)
ROLES = tuple(IMAGES)
MAPS = ("abc","cba","bca","bac","cab","acb")
LEADS = ("low","negative","positive")
FIRST = tuple((MAPS[(i+2*r)%6],LEADS[(i+r)%3],tuple(ROLES[(j+i+r)%4] for j in (0,1,3,2)))
              for r in range(3) for i in range(6))
ORDERS = FIRST+tuple((m,k,order[::-1]) for m,k,order in reversed(FIRST))
PRIMARY = ("ten","twentyseven","shuffle","alternating")
SECONDARY = ("fourteen","seventeen","shuffle2","alternating2")


def datasets(lead):
    gen = Random(271446463)
    def shuffled(v):
        seq = list(v)
        gen.shuffle(seq)
        return seq
    def preamble(count, equal_width):
        cycle=[2,6,4,5,3,7,7,3,2,5,6,4,3,2,7,6]
        if lead=="negative":
            cycle[0] = (1 << 63)+1
        elif lead=="positive":
            for position in range(11 if equal_width else 1):
                cycle[position] = 3 << 34
        return cycle*count
    rows = {}
    for i in range(8):
        rows[f"lead{i}"] = shuffled([i]*251+[(i+j)%8 for j in range(1,6)]),1024
    rows["injection"] = preamble(16,True),256
    rows["ten"] = [10]*240,1024
    rows["twentyseven"] = [27]*240,1024
    rows["shuffle"] = shuffled(list(range(8,32))*10),1024
    rows["alternating"] = [n for p in zip(range(19,7,-1),range(20,32),strict=True) for n in p]*10,1024
    rows["next"] = shuffled(range(43,271)),128
    rows["wide"] = shuffled(range((1<<37)-112,(1<<37)+112)),128
    rows["retrain"] = shuffled(list(range(8))*26),2048
    rows["injection2"] = preamble(13,False),256
    rows["fourteen"] = [14]*208,512
    rows["seventeen"] = [17]*208,512
    rows["shuffle2"] = shuffled(list(range(8,24))*13),512
    rows["alternating2"] = [n for p in zip(range(8,16),range(31,23,-1),strict=True) for n in p]*13,512
    rows["mix"] = shuffled(list(calls.BASE)*13),256
    rows["negative"] = shuffled(range(1<<63,(1<<63)+208)),64
    rows["long"] = shuffled(gen.randrange(1<<(k-1),1<<k) for k in range(36,62) for _ in range(8)),128
    rows["tangent"] = shuffled(range(100000**2-104,100000**2+104)),256
    rows["six"] = [6]*208,512
    rows["seven"] = [7]*208,512
    require(lead in LEADS and len(rows)==27 and sum(len(v) for v,_ in rows.values())==6212,"work")
    return rows


def cases(lead, *, inputs=datasets, candidate_divisions=guarded_seed.divisions,
          prior_divisions=guarded_seed.divisions):
    rows=inputs(lead)
    values={n for seq,_ in rows.values() for n in seq}
    counts={}
    for role in ROLES:
        counts[role]={}
        for n in values:
            if role in ROLES[:2]:
                answer,total = bench.calculate(n,role)
                require(answer is not None,"unexpected fault",n)
                counts[role][n] = (total,0) if n < 1<<32 else (0,total)
            else:
                counter = candidate_divisions if role=="dispatch" else prior_divisions
                counts[role][n] = counter("root_c",n)
    return bench.table(rows,counts)


def sources(root):
    return dict(stock=bench.SOURCE["stock"],v9=bench.SOURCE["v9"],
                guarded=root.parent/"guarded3/stellaris",dispatch=root.parent/"dispatch1/stellaris")


@dataclass(frozen=True)
class Experiment:
    plan: Path
    proof: Path
    images: dict
    sources: Callable
    inputs: Callable
    primary: tuple
    secondary: tuple
    prior: Path = G
    candidate_divisions: Callable = guarded_seed.divisions
    prior_divisions: Callable = guarded_seed.divisions

    def cases(self,lead):
        return cases(lead,inputs=self.inputs,candidate_divisions=self.candidate_divisions,
                     prior_divisions=self.prior_divisions)


DEFAULT = Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY)


def build(root, *, spec=DEFAULT):
    root.mkdir(mode=0o700,parents=True)
    paths = spec.sources(root)
    previous = json.loads(calls.OLD.read_bytes())
    known = (root.parent/"guarded-series1/guarded/fixture").read_bytes()
    require(bench.digest(known)==previous["images"]["guarded"]["executable"],"clock baseline")
    clock = calls.executable(known)[0x6000000]
    groups = {}
    for lead in LEADS:
        folder = root/lead
        folder.mkdir(mode=0o700)
        source,work=spec.cases(lead)
        bases,images = {}, {}
        for key in ROLES:
            path = paths[key]
            data = path.read_bytes()
            require(bench.digest(data)==spec.images[key], "image",key)
            if key in ROLES[:2]:
                bases[key] = bench.assemble(folder/key,key,data,source)
            else:
                receipt = (path.parent/"proof.json").read_bytes()
                require(receipt==(spec.prior if key=="guarded" else spec.proof).read_bytes(),"proof",key)
                bases[key] = piecewise_native.fixture(folder,key,path,data,json.loads(receipt)["layout"]["roots"])
            runner = calls.executable((folder/key/"fixture").read_bytes())[0x6000000]
            require(runner[:0x580]==clock[:0x580] and len(runner)==len(clock),"clock or size",key)
            for mapping in MAPS:
                name,item = calls.relink(folder,key,mapping)
                images[name] = item
        groups[lead] = dict(cases=work,bases=bases,images=images)
        for name in images:
            bench.launch(folder,groups[lead],name,255)
    meta = dict(plan=bench.digest(spec.plan.read_bytes()),orders=ORDERS,groups=groups,
                proof=bench.digest(spec.proof.read_bytes()), prior=bench.digest(spec.prior.read_bytes()))
    with (root/"inputs.json").open("x") as out:
        json.dump(meta,out,indent=1)
        out.write("\n")
    prepared(root,spec=spec)
    print("verified",sum(len(g["images"]) for g in groups.values()),"fixtures")


def verify(data, *, spec=DEFAULT):
    require(data["orders"]==json.loads(json.dumps(ORDERS)) and data["plan"]==bench.digest(spec.plan.read_bytes())
            and data["proof"]==bench.digest(spec.proof.read_bytes())
            and data["prior"]==bench.digest(spec.prior.read_bytes()),
            "plan or proof")
    require(tuple(data["groups"])==LEADS,"preamble order")
    origin = data["groups"]["low"]["cases"]
    for lead in LEADS:
        sheet = data["groups"][lead]
        work=spec.cases(lead)[1]
        require(list(sheet["cases"])==list(origin) and sheet["cases"]==work,"case table",lead)
        require({k:v["image"] for k,v in sheet["bases"].items()}==spec.images,"images")
        require(set(sheet["images"])=={k+"_"+m for k in ROLES for m in MAPS},"fixtures")
        for m in MAPS:
            require(len({sheet["images"][k+"_"+m]["runner"] for k in ROLES})==1,"different clock")
        for n, info in sheet["cases"].items():
            if n not in ("injection","injection2"):
                require(origin[n]==info, "preamble spill",n)
        for role in ROLES[1:]:
            wide = sheet["cases"]["injection"]["divisions"][role][1]
            require(wide == (0 if lead=="low" else 16*33),"unmatched division count",role)
    return [s+"/"+key for key in origin for s in LOOPS]


def prepared(root, *, spec=DEFAULT):
    meta = json.loads((root/"inputs.json").read_bytes())
    verify(meta,spec=spec)
    for lead,sheet in meta["groups"].items():
        for key,record in (sheet["bases"]|sheet["images"]).items():
            require(bench.digest((root/lead/key/"fixture").read_bytes())==record["executable"],"fixture",key)
    return meta


def validate(data, *, spec=DEFAULT):
    keys = verify(data,spec=spec)
    require(data["cpu"]==31 and len(data["records"])==144,"CPU or count")
    for i,row in enumerate(data["records"]):
        t,pos = divmod(i,4)
        mapping,lead,order = ORDERS[t]
        require((row["mapping"],row["lead"],row["label"])==(mapping,lead,order[pos])
                and list(row["ns"])==keys and min(row["ns"].values())>0,"order or times",i)


def measure(root, *, spec=DEFAULT):
    meta = prepared(root,spec=spec)
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    records=[]
    with (root/"runs.jsonl").open("x") as out:
        for mapping,lead,order in ORDERS:
            for role in order:
                ns=bench.launch(root/lead,meta["groups"][lead],role+"_"+mapping,0)
                entry = dict(mapping=mapping,lead=lead,label=role,ns=ns)
                out.write(json.dumps(entry)+"\n")
                out.flush()
                records.append(entry)
    data=dict(meta,cpu=31,records=records)
    validate(data,spec=spec)
    with (root/"results.json").open("x") as out:
        out.write(json.dumps(data,separators=(",",":")).replace('},{"mapping"', '},\n{"mapping"')+"\n")
    print("recorded",len(records),"processes")


def replay(root, *, spec=DEFAULT):
    meta = prepared(root,spec=spec)
    data=json.loads((root/"results.json").read_bytes())
    require(all(data[k]==v for k,v in meta.items()),"setup")
    require(data["records"]==[json.loads(t) for t in (root/"runs.jsonl").read_text().splitlines()],"log")
    validate(data,spec=spec)
    return data


def cells(data, *, spec=DEFAULT):
    validate(data,spec=spec)
    observations = {}
    for i,r in enumerate(data["records"]):
        m = r["mapping"]
        for name,ns in r["ns"].items():
            slot,case = name.split("/")
            pos = "abc".index(slot[-1])
            site = m[pos]
            info = data["groups"][r["lead"]]["cases"][case]
            observations[r["label"],i//4,site,case] = ns/(info["size"]*info["repeats"])
    require(len(observations)==11664,"missing observation")
    return observations


def window(rows,role,lead,site,names):
    out = []
    for t,(mapping,tag,_) in enumerate(ORDERS):
        if tag==lead:
            slot=mapping.index(site)
            times=[rows[role,t,site,n] for n in names]
            out.append(dict(turn=t,slot=slot+1,before=mapping[slot-1],half=t//18,value=median(times),
                            tail=max(times),slow=sum(x>5 for x in times)))
    require(len(out)==12,"rotation count")
    return out


def comparisons(rows, lead, test, reference, *, spec=DEFAULT):
    tests = {}
    indices = [t for t,(_,tag,_) in enumerate(ORDERS) if tag==lead]
    for site in "abc":
        for k in spec.inputs(lead):
            a,b = ([rows[role,t,site,k] for t in indices] for role in (test,reference))
            changes = [100*(v/w-1) for v,w in zip(a,b,strict=True)]
            delta = median(changes)
            spread = max(100*(max(seq)-min(seq))/median(seq) for seq in (a,b))
            direction = "mixed"
            if abs(delta)>spread and all(x*delta>0 for x in changes):
                direction = "slower" if delta>0 else "faster"
            tests[site+"/"+k] = dict(pct=delta,changes=changes,direction=direction,
                                      median=median(a),reference=median(b),tail=max(a))
    return tests


def report(data, *, spec=DEFAULT):
    rows = cells(data,spec=spec)
    for names in (spec.primary,spec.secondary):
        print("groups",names)
        for lead in LEADS:
            for site in "abc":
                for role in ROLES:
                    vals=window(rows,role,lead,site,names)
                    affected=[x for x in vals if x["slow"]]
                    print(lead,site,role,"median %.3f max %.3f"%(median(x["value"] for x in vals),
                          max(x["tail"] for x in vals)),"slow",sum(x["slow"] for x in vals),
                          "any",len(affected),"all",sum(x["slow"]==4 for x in vals),
                          *(str(k)+str(Counter(x[k] for x in affected)) for k in ("slot","before","half")))
    for lead in LEADS:
        for test,ref in (("dispatch","stock"),("dispatch","v9"),("dispatch","guarded"),
                         ("guarded","stock"),("guarded","v9")):
            pairs = comparisons(rows,lead,test,ref,spec=spec)
            print(lead,test,ref,Counter(v["direction"] for v in pairs.values()),
                  "slower %",{k:round(v["pct"],2) for k,v in pairs.items() if v["direction"]=="slower"})


def main(spec=DEFAULT,description=__doc__):
    parser=ArgumentParser(description=description)
    parser.add_argument("stage",choices=("build","check","time","replay","report"))
    parser.add_argument("folder",type=Path)
    opts=parser.parse_args()
    root = opts.folder.resolve()
    if opts.stage in ("report","replay"):
        report(replay(root,spec=spec) if opts.stage=="replay" else json.loads(root.read_bytes()),spec=spec)
    else:
        {"build":build,"check":prepared,"time":measure}[opts.stage](root,spec=spec)


if __name__=="__main__":
    main()
