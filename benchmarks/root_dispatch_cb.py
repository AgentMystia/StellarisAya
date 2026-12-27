"""Independent O/V/Jc/Jcb crossing with exact previous controls and adverse-pair warnings."""
from argparse import ArgumentParser
from functools import partial
import json
from pathlib import Path
from statistics import median

from patcher import root_dispatch_cb
from verification.root_flow import require
from . import root_dispatch as prior, root_dispatch_c as single, root_order
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window
from .root_dispatch_c import PRIMARY, SECONDARY, datasets


PLAN = HERE/"root_dispatch_cb_plan.zh-CN.md"
PROOF = HERE.parent/"verification/dispatch_cb_evidence.json"
PREVIOUS = HERE/"root_dispatch_c.json"
IMAGES = single.IMAGES | {"guarded":single.IMAGES["dispatch"],"dispatch":root_dispatch_cb.EXPECTED}
COUNTERS = (("low","stock","b/retrain"),("low","v9","b/eleven"),("low","v9","b/twentysix"),
            ("negative","stock","b/mix"),("negative","v9","b/mix"),("negative","v9","b/upper"))


def sources(root):
    paths = single.sources(root)
    return paths | {"guarded":paths["dispatch"],"dispatch":root.parent/"dispatch-cb1/stellaris"}


SPEC = prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY,prior=single.PROOF)
comparisons = partial(prior.comparisons,spec=SPEC)


def fixed_controls(data):
    before = json.loads(PREVIOUS.read_bytes())
    single.validate(before)
    require(data["orders"]==before["orders"],"rotation")
    for lead in LEADS:
        current = data["groups"][lead]
        old = before["groups"][lead]
        require(current["cases"]==old["cases"] and
                list(current["cases"])==list(old["cases"]),"different inputs",lead)
        for key,previous in (("stock","stock"),("v9","v9"),("guarded","dispatch")):
            require(current["bases"][key]==old["bases"][previous],"control image",lead,key)
            for label in MAPS:
                require(current["images"][key+"_"+label]==old["images"][previous+"_"+label],
                        "different control",lead,key,label)


def prepared(root):
    data = prior.prepared(root,spec=SPEC)
    fixed_controls(data)
    for lead in LEADS:
        for label in MAPS:
            a,b = (root_order.executable((root/lead/(key+"_"+label)/"fixture").read_bytes())
                   for key in ("guarded","dispatch"))
            require(a.keys()==b.keys(),"ELF segments")
            ranges = [(0x1c2bb6b,0x1c2bb80),(0x1c2bbab,0x1c2bbb8),(0x38297c6,0x38297c7)]
            covered = []
            for start,left in a.items():
                right = b[start]
                expect = bytearray(left)
                for lo,hi in ranges:
                    if start<=lo<start+len(left):
                        require(hi<=start+len(left),"crossing segment boundary")
                        i,j = lo-start,hi-start
                        require(left[i:j]!=right[i:j],"expected difference")
                        expect[i:j] = right[i:j]
                        covered.append(lo)
                require(right==expect,"changed code outside B",lead,label,start)
            require(sorted(covered)==[lo for lo,_ in ranges],"missing B site")
    return data


def cells(data):
    fixed_controls(data)
    return prior.cells(data,spec=SPEC)


def replay(root):
    prepared(root)
    return prior.replay(root,spec=SPEC)


def warnings(rows,role):
    result = {}
    for lead in LEADS:
        for ref in ("stock","v9"):
            changes = comparisons(rows,lead,role,ref)
            for case,p in changes.items():
                count = sum(x>0 for x in p["changes"])
                if count>=11:
                    result[lead,ref,case] = count,p["pct"]
    return result


def report(data):
    rows = cells(data)
    prior.report(data,spec=SPEC)
    print("guarded = Jc, dispatch = Jcb")
    for role in ("guarded","dispatch"):
        for (lead,ref,case),(count,pct) in warnings(rows,role).items():
            print("warning",role,lead,ref,case,count,"/ 12, %.2f%%" % pct)
        for lead,ref,case in COUNTERS:
            pair = comparisons(rows,lead,role,ref)[case]
            print("prior adverse",role,lead,ref,case,sum(x>0 for x in pair["changes"]),
                  "/ 12, %.2f%%" % pair["pct"])
        for lead in LEADS:
            ns = [rows[role,i,"b","negative_min"] for i,(_,tag,_) in enumerate(ORDERS) if tag==lead]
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
