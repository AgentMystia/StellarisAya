"""Keep O/V/Jcb exact controls and measure the direct Q terminal on every prior case."""
from argparse import ArgumentParser
from functools import partial
import json
from pathlib import Path
from statistics import median

from patcher import quadratic_roots as candidate
from verification.quadratic_roots import Arithmetic
from verification.root_flow import require
from . import root_dispatch as prior, root_dispatch_cb as parent
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window
from .root_dispatch_c import PRIMARY, SECONDARY, datasets


PLAN = HERE/"quadratic_roots_plan.zh-CN.md"
PROOF = HERE.parent/"verification/quadratic_evidence.json"
PREVIOUS = HERE/"root_dispatch_cb.json"
IMAGES = parent.IMAGES | {"guarded":parent.IMAGES["dispatch"],"dispatch":candidate.EXPECTED}


def sources(root):
    images=parent.sources(root)
    return images | {"guarded":images["dispatch"],"dispatch":root.parent/"quadratic3/stellaris"}


SPEC=prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY,prior=parent.PROOF,
                      candidate_divisions=Arithmetic.divisions)
cases=partial(prior.cases,inputs=datasets,candidate_divisions=Arithmetic.divisions)
comparisons=partial(prior.comparisons,spec=SPEC)


def fixed_controls(data):
    old=json.loads(PREVIOUS.read_bytes())
    parent.fixed_controls(old)
    require(data["orders"]==old["orders"],"previous orders")
    for lead in LEADS:
        now=data["groups"][lead]
        previous=old["groups"][lead]
        for current,before in (("stock","stock"),("v9","v9"),("guarded","dispatch")):
            require(now["bases"][current]==previous["bases"][before],"changed control",lead,current)
            for label in MAPS:
                require(now["images"][current+"_"+label]==previous["images"][before+"_"+label],
                        "changed wrapper",label,current)
        expected=previous["cases"]
        for key,(seq,_) in datasets(lead).items():
            expected[key]["divisions"]["dispatch"][0]-=sum(8<=n<32 for n in seq)
        require(now["cases"]==expected and list(now["cases"])==list(expected),"work or divisions",lead)


def prepared(root):
    data=prior.prepared(root,spec=SPEC)
    fixed_controls(data)
    return data


def cells(data):
    fixed_controls(data)
    return prior.cells(data,spec=SPEC)


def replay(root):
    prepared(root)
    return prior.replay(root,spec=SPEC)


def old_warnings():
    before=parent.cells(json.loads(PREVIOUS.read_bytes()))
    alerts=parent.warnings(before,"dispatch")
    require(len(alerts)==12,"prior warnings")
    return sorted(set(parent.COUNTERS)|set(alerts))


def report(data):
    rows=cells(data)
    prior.report(data,spec=SPEC)
    print("guarded = Jcb, dispatch = Q")
    retained=old_warnings()
    for role in ("guarded","dispatch"):
        for (lead,ref,case),(count,pct) in parent.warnings(rows,role).items():
            print("warning",role,lead,ref,case,count,"/ 12, %.2f%%" % pct)
        for lead,ref,case in retained:
            pair=comparisons(rows,lead,role,ref)[case]
            print("prior adverse",role,lead,ref,case,sum(x>0 for x in pair["changes"]),
                  "/ 12, %.2f%%" % pair["pct"])
        for lead in LEADS:
            ns=[rows[role,i,"b","negative_min"] for i,(_,tag,_) in enumerate(ORDERS) if tag==lead]
            print("signed minimum",role,lead,"%.3f ns"%median(ns),">70 ns",sum(x>70 for x in ns))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","check","time","report","replay"))
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.stage in ("report","replay"):
        report(replay(root) if args.stage=="replay" else json.loads(root.read_bytes()))
    else:
        if args.stage=="build":
            prior.build(root,spec=SPEC)
        prepared(root)
        if args.stage=="time":
            prior.measure(root,spec=SPEC)
