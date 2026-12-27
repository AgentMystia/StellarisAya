"""G address factors crossed with target, direction, slot and process order."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from patcher import piecewise, root_placement as placement
from verification import piecewise_native
from verification.root_flow import LOOPS, require
from . import compact_roots as bench, root_order as calls


HERE = Path(__file__).resolve().parent
PLAN = HERE/"root_placement_plan.zh-CN.md"
PROOF = HERE.parent/"verification/placement_evidence.json"
OLD = HERE/"root_order.json"
ROLES = tuple(placement.EXPECTED)
FIRST = tuple((m,i%2,tuple(ROLES[(start+k)%4] for k in (0,1,3,2)))
              for i,(m,start) in enumerate(zip(
                  "abc cab bca abc cab bca cba bac acb cba bac acb".split(),
                  (0,2,2,1,1,3,3,2,0,0,3,1),strict=True)))
ORDERS = FIRST+tuple((m,d,row[::-1]) for m,d,row in reversed(FIRST))
PRIMARY = ("nine","twentyfour","shuffle","alternating")
SECONDARY = ("fifteen","twentyfive","eight","thirtyone","sixteen","twentythree")


def datasets():
    gen = Random(271446462)
    def shuffled(seq):
        v = list(seq)
        gen.shuffle(v)
        return v
    rows = {}
    for i in range(8):
        row = [i]*256
        row[(i*17+41)%256] = (i+3)%8
        rows[f"lead{i}"] = row,1024
    rows["lead_mix"] = shuffled(list(range(8))*32),1024
    rows["nine"] = [9]*240,1024
    rows["twentyfour"] = [24]*240,1024
    rows["shuffle"] = shuffled(list(range(8,32))*10),1024
    rows["alternating"] = [x for pair in zip(range(8,20),range(31,19,-1),strict=True) for x in pair]*10,1024
    rows["next"] = shuffled(range(37,265)),256
    rows["switch"] = shuffled(range((1<<35)-97,(1<<35)+127)),256
    rows["top"] = shuffled(range((1<<62)-104,(1<<62)+104)),256
    rows["fifteen"] = [15]*208,256
    rows["twentyfive"] = [25]*208,256
    rows["signed"] = shuffled(([1<<40]*15+[(1<<63)+1])*13),256
    rows["eight"] = [8]*208,256
    rows["thirtyone"] = [31]*208,256
    rows["tiny"] = shuffled(list(range(8))*26),256
    rows["sixteen"] = [16]*208,256
    rows["twentythree"] = [23]*208,256
    rows["mix"] = shuffled(list(calls.BASE)*13),256
    rows["seven"] = [7]*208,256
    rows["thirtytwo"] = [32]*208,256
    require(len(rows)==27 and sum(len(seq) for seq,_ in rows.values())==6212,"work")
    return rows


def product(root, role):
    return root.parent/"placement-products"/role/"stellaris"


def build(root):
    root.mkdir(mode=0o700,parents=True)
    source, cases = bench.table(datasets(),{})
    proof = json.loads(PROOF.read_bytes())
    require((root.parent/"placement-products/proof.json").read_bytes()==PROOF.read_bytes(),"proof binding")
    # Generate the same two linker templates and the common runner.
    # Neither template is timed in this four-way placement experiment.
    for k in ("stock","v9"):
        bench.assemble(root/k,k,bench.SOURCE[k].read_bytes(),source)
    old_path = root.parent/"guarded-series1/guarded/fixture"
    old_image = old_path.read_bytes()
    old = json.loads(calls.OLD.read_bytes())
    require(bench.digest(old_image)==old["images"]["guarded"]["executable"], "old fixture")
    before = calls.executable(old_image)
    bases, images = {}, {}
    for role, expected in placement.EXPECTED.items():
        path = product(root,role)
        data = path.read_bytes()
        check = proof["roles"][role]
        require(bench.digest(data)==check["identity"]==expected,"role",role)
        bases[role] = piecewise_native.fixture(root,role,path,data,check["layout"]["roots"])
        linked = calls.executable((root/role/"fixture").read_bytes())
        require(before[0x6000000][:0x580]==linked[0x6000000][:0x580] and
                len(before[0x6000000])==len(linked[0x6000000]), "clock or table size")
        if role=="base":
            require(all(b==linked[a] for a,b in before.items() if a!=0x6000000),"G changed")
        for mapping in calls.MAPS:
            name, item = calls.relink(root,role,mapping)
            images[name] = item
    meta = dict(plan=bench.digest(PLAN.read_bytes()), old=bench.digest(OLD.read_bytes()),
                proof=bench.digest(PROOF.read_bytes()), orders=ORDERS, cases=cases, images=images,bases=bases)
    for name in images:
        bench.launch(root,meta,name,255)
    with (root/"inputs.json").open("x") as out:
        json.dump(meta,out,indent=1)
        out.write("\n")
    prepared(root)
    print("verified",len(images),"placements")


def verify(data):
    require(data["orders"]==json.loads(json.dumps(ORDERS)) and data["plan"]==bench.digest(PLAN.read_bytes())
            and data["proof"]==bench.digest(PROOF.read_bytes()) and data["old"]==bench.digest(OLD.read_bytes()),
            "plan or inputs")
    cases = bench.table(datasets(),{})[1]
    require(data["cases"]==cases and list(data["cases"])==list(cases),"input table")
    hashes = {x["values"] for x in cases.values()}
    for prior in (OLD,calls.OLD):
        require(hashes.isdisjoint(v["values"] for v in json.loads(prior.read_bytes())["cases"].values()),
                "repeated prior group")
    require({k:v["image"] for k,v in data["bases"].items()}==placement.EXPECTED,"images")
    require(set(data["images"])=={k+"_"+m for k in ROLES for m in calls.MAPS},"fixture set")
    for mapping in calls.MAPS:
        require(len({data["images"][k+"_"+mapping]["runner"] for k in ROLES})==1,"different runner")
    return [site+"/"+key for key in cases for site in LOOPS]


def prepared(root):
    data = json.loads((root/"inputs.json").read_bytes())
    verify(data)
    for k, rec in (data["bases"] | data["images"]).items():
        require(bench.digest((root/k/"fixture").read_bytes())==rec["executable"],"fixture changed",k)
    return data


def validate(data):
    keys = verify(data)
    require(data["cpu"]==31 and len(data["records"])==96,"CPU or process count")
    for i, rec in enumerate(data["records"]):
        t, j = divmod(i,4)
        expected, direction, roles = ORDERS[t]
        require((rec["mapping"],rec["direction"],rec["label"])==(expected,direction,roles[j]) and
                list(rec["ns"])==(keys[::-1] if direction else keys) and all(x>0 for x in rec["ns"].values()),
                "order or times", i)


def measure(root):
    meta = prepared(root)
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    records = []
    with (root/"runs.jsonl").open("x") as out:
        for mapping,d,roles in ORDERS:
            for label in roles:
                ns = bench.launch(root,meta,label+"_"+mapping,d)
                item = dict(mapping=mapping,direction=d,label=label,ns=ns)
                out.write(json.dumps(item)+"\n")
                out.flush()
                records.append(item)
    result = dict(meta,cpu=31,records=records)
    validate(result)
    with (root/"results.json").open("x") as out:
        out.write(json.dumps(result,separators=(",",":")).replace('},{"mapping"', '},\n{"mapping"')+"\n")
    print("recorded",len(records),"processes")


def replay(root):
    meta = prepared(root)
    data = json.loads((root/"results.json").read_bytes())
    require(all(data[k]==v for k,v in meta.items()),"metadata")
    require(data["records"]==[json.loads(t) for t in (root/"runs.jsonl").read_text().splitlines()],"log")
    validate(data)
    return data


def cells(data, names=PRIMARY):
    """Summarize related inputs per process before comparing directions."""
    validate(data)
    result = {}
    for i, record in enumerate(data["records"]):
        turn = i//4
        mapping, direction, _ = ORDERS[turn]
        for slot, site in enumerate(mapping):
            values = []
            for name in names:
                info = data["cases"][name]
                ns = record["ns"]["root_"+"abc"[slot]+"/"+name]
                values.append(ns/info["size"]/info["repeats"])
            key = record["label"], turn, site
            require(key not in result, "duplicate process observation")
            result[key] = dict(values=values, slot=slot+1, direction=direction, half=turn//12,
                               before=mapping[(slot+(1 if direction else -1))%3],
                               value=median(values), tail=max(values), slow=sum(v>5 for v in values))
    require(len(result)==288,"missing process observation")
    return result


def effects(table,site):
    out = {k:[] for k in ("gate0","gate1","move0","move1","gate","move","interaction")}
    for t in range(24):
        a,b,c,d = (table[role,t,site]["value"] for role in ROLES)
        for k, value in zip(out, (b-a,d-c,c-a,d-b,(b-a+d-c)/2,(c-a+d-b)/2,d-b-c+a),strict=True):
            out[k].append(value)
    return out


def report(data):
    for names in (PRIMARY,SECONDARY):
        table = cells(data,names)
        print("cases",*names)
        for role in ROLES:
            for site in "abc":
                records = [table[role,t,site] for t in range(24)]
                affected = [r for r in records if r["slow"]]
                print(role,site,"slow",sum(r["slow"] for r in records),"processes",len(affected),
                      "all slow",sum(r["slow"]==len(names) for r in records),
                      "median %.3f max %.3f"%(median(r["value"] for r in records),max(r["tail"] for r in records)),
                      *(str(k)+str(Counter(r[k] for r in affected)) for k in ("half","direction","slot","before")))
        for t,(mapping,d,_) in enumerate(ORDERS):
            print(t+1,mapping,d,*(f"{table[role,t,'c']['value']:.3f}/{table[role,t,'c']['slow']}"
                                  for role in ROLES))
        for site in "abc":
            for code, values in effects(table,site).items():
                print(site,code,"median %.3f range %.3f..%.3f"%(median(values),min(values),max(values)),
                      "negative/positive",sum(x<0 for x in values),sum(x>0 for x in values))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=("build","check","time","replay","report"))
    parser.add_argument("directory",type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    if args.stage in ("report","replay"):
        report(replay(root) if args.stage=="replay" else json.loads(root.read_bytes()))
    else:
        {"build":build,"check":prepared,"time":measure}[args.stage](root)
