"""Return to G's full width, sign, mixed and historical sample matrix with Rd and Rt."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from patcher import ORIGINAL, RELEASE, direct_root, piecewise, tiny_exit
from verification.direct_root import Arithmetic as Direct
from verification.tiny_exit import Arithmetic as Tiny
from verification.root_flow import LOOPS,require
from . import compact_roots as bench, guarded_roots as prior, piecewise_roots as trial
from . import split_roots as fixtures


HERE=Path(__file__).resolve().parent
PLAN=HERE/"root_widths_plan.zh-CN.md"
OLD=HERE/"guarded_roots.json"
PROOFS={k:HERE.parent/"verification"/p for k,p in
        (("rd","direct_root_evidence.json"),("rt","tiny_exit_evidence.json"))}
IMAGES=dict(stock=ORIGINAL,v9=RELEASE,rd=direct_root.EXPECTED,rt=tiny_exit.EXPECTED)
LABELS=tuple(IMAGES)
ORDERS=tuple(tuple(LABELS[prior.LABELS.index(k)] for k in row) for row in prior.ORDERS)
PAIRS=(("rd","stock"),("rt","stock"),("rd","v9"),("rt","v9"),("rt","rd"))


def sources(root):
    return dict(stock=piecewise.STOCK,v9=bench.SOURCE["v9"],rd=root.parent/"direct-root1/stellaris",
                rt=root.parent/"tiny-exit1/stellaris")


def proofs():
    return {label:bench.digest(path.read_bytes()) for label,path in PROOFS.items()}


def inputs(raw):
    norm,history=bench.history(raw)
    groups=trial.datasets(norm)
    values={n for seq,_ in groups.values() for n in seq}
    counts={k:{n:trial.divisions(n,k) for n in values} for k in LABELS[:2]}
    source,cases=bench.table(groups,counts)
    for label,model in (("rd",Direct),("rt",Tiny)):
        by_site={s:{n:model.divisions(s,n) for n in values} for s in LOOPS}
        check,work=bench.table(groups,by_site)
        require(check==source,"changed native table")
        for name,item in work.items():
            cases[name]["divisions"][label]=item["divisions"]
    return source,cases,history


def verify_meta(meta):
    require(meta["plan"]==bench.digest(PLAN.read_bytes()) and meta["previous"]==bench.digest(OLD.read_bytes())
            and meta["proof"]==proofs() and meta["order"]==[list(r) for r in ORDERS],"plan or receipts")
    previous=json.loads(OLD.read_bytes())
    prior.verify_meta(previous)
    receipts={k:json.loads(p.read_bytes()) for k,p in PROOFS.items()}
    require(receipts["rt"]["parent"]==receipts["rd"]["candidate"] and
            receipts["rd"]["faults"]==receipts["rt"]["faults"] and
            receipts["rd"]["forced_native"]==receipts["rt"]["forced_native"],"fault controls")
    require(tuple(meta["images"])==LABELS and tuple(meta["cases"])==tuple(previous["cases"]) and
            len(meta["cases"])==27 and meta["history"]==previous["history"] and
            meta["history"]["observations"]==1104 and meta["history"]["pc"]=="0x1c2c718","cases")
    for k,identity in IMAGES.items():
        record=meta["images"][k]
        require(record["image"]==identity and record["runner"]==previous["images"]["stock"]["runner"],
                "image or clock",k)
        if k in PROOFS:
            evidence=receipts[k]
            require(evidence["candidate"]==identity and evidence["history"]==meta["history"],
                    "wrong receipt",k)
        else:
            require(record==previous["images"][k],"changed control fixture",k)
    work={}
    for name,item in meta["cases"].items():
        old=previous["cases"][name]
        expected={k:old["divisions"][k] for k in LABELS[:2]}
        for k in PROOFS:
            proof=receipts[k]["cases"][name]
            expected[k]=proof["divisions"]
            require(proof==old | {"divisions":expected[k]},"different historical answer",k,name)
        require(item==old | {"divisions":expected} and expected["rd"]==expected["rt"],
                "different input or division count",name)
        for site in LOOPS:
            work[site+"/"+name]=item["size"]*item["repeats"]
    return work


def prepared(root):
    meta=json.loads((root/"inputs.json").read_bytes())
    verify_meta(meta)
    return fixtures.confirm_files(root,meta,sources(root),IMAGES)


def summary(data):
    require(data["cpu"]==31,"CPU affinity")
    return trial.observations(data,verify_meta(data),LABELS,ORDERS,PAIRS)


def replay(root):
    return fixtures.replay_log(root,prepared(root),inputs)


def report(data,all_rows=False):
    results=summary(data)
    for pair in PAIRS:
        groups={"all":set(results)}
        if pair[1]=="v9":
            groups.update(old17=trial.OLD_KEYS,prior20=fixtures.PREVIOUS)
        for title,items in groups.items():
            chosen={k:pairs[pair] for k,(_,pairs) in results.items() if k in items}
            warnings={k:[sum(t>0 for t in v["changes"]),round(v["pct"],2)] for k,v in chosen.items()
                      if sum(t>0 for t in v["changes"])>=7}
            print(pair,title,Counter(t["direction"] for t in chosen.values()),"7/8 or 8/8",warnings)
    print("median ns / max ns  O V Rd Rt")
    for k,(stats,pairs) in results.items():
        if all_rows or k.endswith(("/norm","/threshold","/small_mixed","/long","/signed_min",
                                  "/unsigned_max","/mixed_bands")) or "/fixed_" in k:
            print(k," ".join(f'{s["ns"]:.3f}/{s["tail"]:.3f}' for s in stats.values()))
            print(" "," ".join(f'{a}/{b} {pairs[a,b]["pct"]:+.2f}% {pairs[a,b]["direction"]}'
                               for a,b in PAIRS))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","check","time","report","replay"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--all",action="store_true")
    args=cli.parse_args()
    root=args.path.resolve()
    if args.stage=="build":
        fixtures.build_fixtures(root,sources(root),inputs,proofs(),PLAN,OLD,ORDERS,prepared)
    elif args.stage=="check":
        print(prepared(root)["proof"])
    elif args.stage=="time":
        trial.record_processes(root,31,prepared(root),ORDERS,summary)
    else:
        report(replay(root) if args.stage=="replay" else json.loads(root.read_bytes()),args.all)
