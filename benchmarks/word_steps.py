"""Recheck the arithmetic parent with equal PC and instruction-length traces."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import json

from . import word_update as bench
from verification.word_steps import experiment, require


PLAN=Path(__file__).with_name("word_steps_plan.zh-CN.md")
KEYS="ORNT"
ORDERS=("ORNT","TNRO","RNTO","OTNR","NTOR","ROTN","TORN","NROT")
OPTIONS=dict(keys=KEYS,orders=ORDERS,plan=PLAN)


def scores(result):
    require(bench.digest((json.dumps(result["proof"],sort_keys=True,indent=1)+"\n").encode())
            ==result["files"]["proof.json"],"modified step proof")
    return bench.summary(result,**OPTIONS)


def report(result):
    data=scores(result)
    for name,row in data.items():
        print(f"{name:10}",*(f"{k} {r['ns']:.3f} {r['pct']:+.2f}% {r['direction']}"
                               for k,r in row.items()))
    for k in KEYS[1:]:
        print(k,dict(Counter(row[k]["direction"] for row in data.values())))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","time","report","replay"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    folder=args.path.resolve()
    if args.stage=="build":
        proof=experiment(args.stock.read_bytes(),folder)
        bench.native(folder,proof,KEYS,PLAN)
    elif args.stage=="time":
        bench.measure(folder,args.cpu,**OPTIONS)
    elif args.stage=="replay":
        data=json.loads((folder/"results.json").read_bytes())
        records=[json.loads(s) for s in (folder/"runs.jsonl").read_text().splitlines()]
        require(data["records"]==records and data["files"]==bench.inputs(folder,KEYS,PLAN) and
                data["states"]==json.loads((folder/"inputs.json").read_bytes())["states"] and
                data["proof"]==json.loads((folder/"proof.json").read_bytes()),"original records")
        report(data)
    else:
        report(json.loads(folder.read_bytes()))
