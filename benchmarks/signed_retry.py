"""Test Rb's positive-divisor loop under the same O/V/Q controls and warning rules."""
from argparse import ArgumentParser
from functools import partial
import json
from pathlib import Path
from statistics import median

from patcher import signed_retry as candidate
from verification.root_flow import require
from verification.signed_retry import Arithmetic
from . import root_dispatch as prior, root_dispatch_cb as paired, quadratic_roots as parent
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window
from .root_dispatch_c import PRIMARY, SECONDARY, datasets


PLAN=HERE/"signed_retry_plan.zh-CN.md"
PROOF=HERE.parent/"verification/signed_retry_evidence.json"
PREVIOUS=HERE/"quadratic_roots.json"
IMAGES=parent.IMAGES | {"guarded":parent.IMAGES["dispatch"],"dispatch":candidate.EXPECTED}
SIGNED=("negative_min","negative_zero")


def sources(root):
    old=parent.sources(root)
    return old | {"guarded":old["dispatch"],"dispatch":root.parent/"signed-retry2/stellaris"}


SPEC=prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY,prior=parent.PROOF,
                      prior_divisions=parent.Arithmetic.divisions,candidate_divisions=Arithmetic.divisions)
comparisons=partial(prior.comparisons,spec=SPEC)
warnings=paired.warnings


def fixed_controls(data):
    older=json.loads(PREVIOUS.read_bytes())
    parent.fixed_controls(older)
    compare_controls(data,older)


def compare_controls(data,older):
    require(data["orders"]==older["orders"],"changed orders")
    for lead in LEADS:
        a,b=data["groups"][lead],older["groups"][lead]
        for key,ref in (("stock","stock"),("v9","v9"),("guarded","dispatch")):
            require(a["bases"][key]==b["bases"][ref],"control",key)
            for m in MAPS:
                require(a["images"][key+"_"+m]==b["images"][ref+"_"+m],"different executable",key,m)
        expected={label:value | {"divisions":value["divisions"] | {"guarded":value["divisions"]["dispatch"]}}
                  for label,value in b["cases"].items()}
        require(a["cases"]==expected and list(a["cases"])==list(expected),"work or input")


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
    rows=parent.cells(json.loads(PREVIOUS.read_bytes()))
    result=sorted(set(parent.old_warnings())|set(warnings(rows,"dispatch")))
    require(len(result)==18,"changed warnings")
    return result


def report(data):
    rows=cells(data)
    prior.report(data,spec=SPEC)
    retained=old_warnings()
    print("guarded = Q, dispatch = Rb")
    for role in ("guarded","dispatch"):
        for (lead,ref,case),(count,pct) in warnings(rows,role).items():
            print("warning",role,lead,ref,case,count,"/ 12, %.2f%%" % pct)
        for lead,ref,case in retained:
            pair=comparisons(rows,lead,role,ref)[case]
            print("prior adverse",role,lead,ref,case,sum(x>0 for x in pair["changes"]),
                  "/ 12, %.2f%%" % pair["pct"])
    for lead in LEADS:
        for case in SIGNED:
            for role in ROLES:
                times=[rows[role,t,"b",case] for t,(_,tag,_) in enumerate(ORDERS) if tag==lead]
                print(lead,case,role,"median %.3f max %.3f"%(median(times),max(times)),
                      ">70 ns",sum(x>70 for x in times))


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
