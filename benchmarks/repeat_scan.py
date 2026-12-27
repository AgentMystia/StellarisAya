"""Re-use the two full economy parents and one capacity control for REPNE SCASD."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median

from . import ordered_scan as call
from verification import repeat_scan as repeat
from verification.root_flow import require
from patcher import ORIGINAL, V21B, RELEASE


COUNTS=(0,1,2,4,7,8,16,17,64,108,211,212,213,256,337,512)
WORK=1024
PLAN=Path(__file__).with_name("repeat-plan.zh-CN.md")
LABELS=("stock","v9","v21b","repeat")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def build(root):
    original=call.REPO.parent/"bootstrap/stellaris"
    artifact=root/"repeat_input"
    result=repeat.build(original,artifact)
    images={}
    controls=(original,call.PRIVATE/"v9/stellaris",call.PRIVATE/"v21b/stellaris")
    for name,path,expected in zip(LABELS[:3],controls,(ORIGINAL,RELEASE,V21B),strict=True):
        require(digest(path)==expected,"wrong input",name)
        images[name]=call.image(path,root/name,COUNTS,WORK)
    path=artifact/"stellaris"
    images["repeat"]=call.link_checked(path,root/"repeat",COUNTS,WORK,path.read_bytes(),result["candidate"])
    meta=dict(images=images,lengths=COUNTS,work=WORK,plan=digest(PLAN),
              source=digest(call.HERE/"ordered_scan.c"),proof=digest(artifact/"repeat.json"))
    with (root/"inputs.json").open("x") as f:
        json.dump(meta,f,indent=1)
    return result


def report(raw):
    require(raw["lengths"]==list(COUNTS) and raw["plan"]==digest(PLAN) and
            raw["work"]==WORK and tuple(raw["images"])==LABELS,"experiment mismatch")
    expect={f"{parent}/{d}/{n}" for parent in call.PARENTS for d in call.CASES for n in COUNTS}
    require(set(raw["cases"])==expect,"missing tasks")
    result={}
    for key,entry in raw["cases"].items():
        ns=entry["ns"]
        require(set(ns)==set(LABELS) and all(len(t)==8 and min(t)>0 for t in ns.values()),"eight pairs")
        require(entry["iterations"]>0,"empty sample")
        spread={k:100*(max(v)-min(v))/median(v) for k,v in ns.items()}
        rows=result[key]=dict(spread=spread,median_ns={k:median(v)/entry["iterations"] for k,v in ns.items()},
                             tail_ns={k:max(v)/entry["iterations"] for k,v in ns.items()})
        for label in LABELS[:-1]:
            changes=[100*(trial/control-1) for trial,control in zip(ns["repeat"],ns[label],strict=True)]
            m=median(changes)
            decision="mixed"
            if abs(m)>max(spread["repeat"],spread[label]) and all(x*m>0 for x in changes):
                decision="faster" if m<0 else "slower"
            rows[label]=dict(changes=changes,median_pct=m,direction=decision)
    return result


def measure(root):
    inputs=json.loads((root/"inputs.json").read_bytes())
    require(inputs["plan"]==digest(PLAN) and inputs["source"]==digest(call.HERE/"ordered_scan.c")
            and digest(root/"repeat_input/repeat.json")==inputs["proof"],"changed measurement")
    with (root/"results.json").open("x") as output:
        trial=call.measure(root,inputs["images"],inputs["lengths"],max(os.sched_getaffinity(0)))
        json.dump(trial,output,indent=1)
        output.write("\n")
    rows={}
    for key in sorted(trial["summary"]):
        a,b,c,_=trial["records"][0]["stock"][key]
        rows[key]=dict(iterations=a,sum=b,callbacks=c,
                       ns={name:[p[name][key][-1] for p in trial["records"]] for name in LABELS})
    data=inputs | dict(cases=rows,cpu=trial["cpu"],order=[list(p) for p in trial["records"]])
    report(data)
    with (root/"summary.json").open("x") as output:
        json.dump(data,output,indent=1)
        output.write("\n")
    return data


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("build","time","report"))
    parser.add_argument("path",type=Path)
    args=parser.parse_args()
    root=args.path.resolve()
    if args.action=="build":
        print(build(root)["candidate"])
    else:
        table=report(measure(root) if args.action=="time" else json.loads(root.read_bytes()))
        for d in call.CASES:
            for n in COUNTS:
                r=table[f"resource/{d}/{n}"]
                print(d,n,*(f"{r['median_ns'][k]:.2f}" for k in LABELS),r["stock"]["direction"])
