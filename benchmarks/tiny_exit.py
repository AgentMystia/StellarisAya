"""Isolate the 2..7 B terminal with O, V and Rd as immutable controls."""
from argparse import ArgumentParser
from functools import partial
import json
from pathlib import Path
from statistics import median

from patcher import tiny_exit as candidate
from verification.root_flow import require
from verification.tiny_exit import Arithmetic, JUMP, TAIL, STOP, TINY, LENGTH
from . import direct_root as parent, root_dispatch as prior, root_order
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window
from .root_dispatch_c import PRIMARY, SECONDARY, datasets
from .signed_retry import SIGNED, compare_controls, old_warnings, warnings


PLAN=HERE/"tiny_exit_plan.zh-CN.md"
PROOF=HERE.parent/"verification/tiny_exit_evidence.json"
PREVIOUS=HERE/"direct_root.json"
IMAGES=parent.IMAGES | {"guarded":parent.IMAGES["dispatch"],"dispatch":candidate.EXPECTED}
FOCUS=(("low","stock","b/retrain"),)+parent.FOCUS
SMALL=tuple("lead"+str(n) for n in range(8))+("retrain","cuts","sevens")


def sources(root):
    old=parent.sources(root)
    return old | {"guarded":old["dispatch"],"dispatch":root.parent/"tiny-exit1/stellaris"}


SPEC=prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY,prior=parent.PROOF,
                      prior_divisions=parent.Arithmetic.divisions,candidate_divisions=Arithmetic.divisions)
comparisons=partial(prior.comparisons,spec=SPEC)


def fixed_controls(data):
    before=json.loads(PREVIOUS.read_bytes())
    parent.fixed_controls(before)
    compare_controls(data,before)


def prepared(root):
    data=prior.prepared(root,spec=SPEC)
    fixed_controls(data)
    for lead in LEADS:
        for label in MAPS:
            old,new=(root_order.executable((root/lead/(key+"_"+label)/"fixture").read_bytes())
                     for key in ("guarded","dispatch"))
            require(old.keys()==new.keys(),"different segments")
            edits=set()
            for pc,body in old.items():
                if pc<=JUMP and STOP<=pc+len(body):
                    expect=bytearray(body)
                    expect[JUMP-pc:JUMP+5-pc]=new[pc][JUMP-pc:JUMP+5-pc]
                    expect[TAIL-pc:STOP-pc]=b"\x90"*13
                    require(new[pc]==expect and body!=expect,"other inline change")
                    edits.add("inline")
                elif pc+len(body)==TINY:
                    require(new[pc][:-LENGTH]==body,"other helper change")
                    edits.add("terminal")
                else:
                    require(body==new[pc],"changed runner")
            require(edits=={"inline","terminal"},"missing differences")
    return data


def cells(data):
    fixed_controls(data)
    return prior.cells(data,spec=SPEC)


def replay(root):
    prepared(root)
    return prior.replay(root,spec=SPEC)


def report(data):
    rows=cells(data)
    prior.report(data,spec=SPEC)
    retained=old_warnings()
    print("guarded = Rd, dispatch = Rt")
    for role in ("guarded","dispatch"):
        for (lead,ref,case),(count,pct) in warnings(rows,role).items():
            print("warning",role,lead,ref,case,count,"/ 12, %.2f%%"%pct)
        for lead,ref,case in retained:
            pair=comparisons(rows,lead,role,ref)[case]
            print("focus" if (lead,ref,case) in FOCUS else "prior adverse",role,lead,ref,case,
                  sum(x>0 for x in pair["changes"]),"/ 12, %.2f%%"%pair["pct"])
        for lead in LEADS:
            for case in SIGNED+SMALL:
                ns=[rows[role,i,"b",case] for i,(_,tag,_) in enumerate(ORDERS) if tag==lead]
                print(lead,role,case,"median %.3f max %.3f"%(median(ns),max(ns)),">70 ns",sum(x>70 for x in ns))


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
