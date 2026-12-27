"""Extract complete arithmetic boundaries from verified private movement histories.

The original game supplied the parent inputs and outputs. The internal snapshots
are computed in the independent stock guest. Never publish the private corpus.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
from time import monotonic_ns

from . import observed_calls, stock_closure
from .observed_motion import Replay
from .change_scope import sha,require,ROOT
from .stock_closure import PRODUCT,ORIGINAL,canonical

EVIDENCE = ROOT/"evidence"
PLAN = ROOT/"benchmarks/root-regression-plan.zh-CN.md"
SITES = {"a":2820,"b":252,"c":252,"e":2820}


def environment():
    options=stock_closure.dependencies()
    sources=options["project_sources"]
    # The CLI module can be __main__ or an import. The runner of a later
    # experiment has no role when deriving the immutable stock inputs.
    sources["verification/root_examples.py"]=sha(Path(__file__).read_bytes())
    sources.pop("verification/root_regression.py",None)
    return sha(canonical(options))


def bind(paths):
    calls=(EVIDENCE/"cloud-calls.json").read_bytes()
    paired=(EVIDENCE/"cloud-v29cb.json").read_bytes()
    report=json.loads(calls)
    require(observed_calls.check(report,json.loads(paired)["pairs"])==report["total"],
            "unverified call receipts")
    proof=dict(calls=sha(calls),years=sha(paired),plan=sha(PLAN.read_bytes()),sources={})
    groups={}
    for role in (ORIGINAL,PRODUCT):
        for run,row in sorted(report["runs"].items()):
            if row["image"]!=role:
                continue
            require(run==Path(run).name and run.startswith("offline-"),"unexpected run")
            data=(paths/run/"calls.jsonl").read_bytes()
            require(sha(data)==row["source"],"different observation file")
            proof["sources"][run]=row["source"]
            groups[run]=(row,data)
    require(len(groups)==4,"wrong caller set")
    return proof,groups


def snapshots(stock,product,groups):
    pair=Replay(stock,product)
    states=[]
    windows=[]
    counts=Counter()
    for run,(report,data) in groups.items():
        original=observed_calls.partition(data,report["date"])
        for win in report["windows"]:
            if win["kind"]!="motion":
                continue
            rows=original[win["start"]]
            history=sha256()
            projected=[]
            begin=len(states)
            require(win["observed"]==win["replayed"]==len(rows) and
                    win["records"]==sha(canonical(rows)),"unknown movement")
            for row in rows:
                item=pair.project(row)
                projected.append(item)
                caller=pair.original
                result=caller.execute(item)
                require(result["output"]==row["output"],"wrong original movement")
                history.update(repr(caller.events).encode("ascii"))
                require(len(caller.snapshots)==2*len(caller.events_five),"unpaired stock result")
                for instance,(key,n,_,_) in enumerate(caller.events_five):
                    start,end=caller.snapshots[instance*2:instance*2+2]
                    require(start[:2]==(key,"before") and end[:2]==(key,"after"),"unpaired site")
                    counts[key]+=1
                    # Repetitions preserve the exact source call and site order.
                    states.append([len(windows),row["ordinal"],key,n,start[2],end[2]])
            require(win["histories"]==history.hexdigest() and win["ordered"]==sha(canonical(projected)),
                    "original histories differ")
            windows.append(dict(run=run,first=win["start"],start=begin,stop=len(states),
                                projections=win["ordered"],traces=win["histories"],calls=len(rows)))
    require(counts==SITES and len(windows)==12 and sum(x["calls"]for x in windows)==3072,
            "unexpected stock roots")
    return dict(windows=windows,states=states,counts=dict(counts))


def prepare(stock,product,runs):
    require(sha(stock)==ORIGINAL and sha(product)==PRODUCT,"wrong image")
    record,groups=bind(runs)
    version=environment()
    receipt=snapshots(stock,product,groups)
    require(environment()==version,"unstable tooling")
    receipt.update(identity=record,tools=version,stock=ORIGINAL,reference=PRODUCT)
    return canonical(receipt)


def read(raw,pin,runs):
    require(sha(raw)==pin,"untrusted private corpus")
    data=json.loads(raw)
    require(data["tools"]==environment() and data["identity"]==bind(runs)[0],"stale corpus")
    require(data["stock"]==ORIGINAL and data["reference"]==PRODUCT and
            len(data["windows"])==12 and Counter(x[2]for x in data["states"])==SITES,"wrong corpus")
    return data


def main():
    parser=ArgumentParser(description=__doc__)
    for name in ("stock","product","runs","save"):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    os.umask(0o077)
    begin=monotonic_ns()
    raw=prepare(args.stock.read_bytes(),args.product.read_bytes(),args.runs)
    if args.save.exists():
        require(args.save.read_bytes()==raw,"different caller corpus")
    else:
        with args.save.open("xb") as out:
            out.write(raw)
    print(json.dumps(dict(ns=monotonic_ns()-begin,pin=sha(raw),counts=SITES,size=len(raw))))


if __name__=="__main__":
    main()
