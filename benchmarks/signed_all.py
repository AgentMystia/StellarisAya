"""Compare Ra to O, V and Rd under two independently recorded input schedules."""
from argparse import ArgumentParser
from collections import Counter
from functools import partial
import json
from pathlib import Path
from statistics import median

from patcher import signed_all as candidate
from verification.root_flow import LOOPS,require
from verification.signed_all import Arithmetic, APPEND, ORIGIN, NEW
from . import compact_roots as bench, piecewise_roots as trial, split_roots as fixtures
from . import direct_root as parent, root_dispatch as prior, root_order, root_widths as widths
from . import tiny_exit as rejected
from .root_dispatch import HERE, LEADS, MAPS, ORDERS, ROLES, window
from .root_dispatch_c import PRIMARY, SECONDARY, datasets
from .signed_retry import SIGNED, warnings


PLAN=HERE/"signed_all_plan.zh-CN.md"
PROOF=HERE.parent/"verification/signed_all_evidence.json"
OLD=HERE/"root_widths.json"
IMAGES=parent.IMAGES | {"guarded":parent.IMAGES["dispatch"],"dispatch":candidate.EXPECTED}
WIDTH_IMAGES={key:widths.IMAGES[key] for key in ("stock","v9","rd")} | {"ra":candidate.EXPECTED}
WIDTH_LABELS=tuple(WIDTH_IMAGES)
WIDTH_ORDERS=tuple(tuple("ra" if role=="rt" else role for role in row) for row in widths.ORDERS)
WIDTH_PAIRS=(("rd","stock"),("ra","stock"),("rd","v9"),("ra","v9"),("ra","rd"))


def sources(root):
    src=parent.sources(root)
    return src | {"guarded":src["dispatch"],"dispatch":root.parent/"signed-all2/stellaris"}


SPEC=prior.Experiment(PLAN,PROOF,IMAGES,sources,datasets,PRIMARY,SECONDARY,prior=parent.PROOF,
                      prior_divisions=parent.Arithmetic.divisions,candidate_divisions=Arithmetic.divisions)
comparisons=partial(prior.comparisons,spec=SPEC)


def check_segments(rd,ra):
    old,new=(root_order.executable(p.read_bytes()) for p in (rd,ra))
    require(old.keys()==new.keys(),"fixture segments")
    edits=set()
    for pc,body in old.items():
        expect=bytearray(body)
        if pc+len(body)==APPEND:
            require(len(new[pc])==len(body)+64,"retry extent")
            expect.extend(new[pc][-64:])
            edits.add("tail")
        for name in NEW:
            a=ORIGIN[name]-pc
            if 0<=a and a+5<=len(body):
                require(new[pc][a]==0xe9 and new[pc][a:a+5]!=body[a:a+5],"missing gate")
                expect[a:a+5]=new[pc][a:a+5]
                edits.add(name)
        require(expect==new[pc],"other executable change",pc)
    require(edits=={"tail",*NEW},"missing edited sites")


def prepared(root):
    meta=prior.prepared(root,spec=SPEC)
    rejected.fixed_controls(meta)
    for lead in LEADS:
        for m in MAPS:
            check_segments(*(root/lead/(role+"_"+m)/"fixture" for role in ("guarded","dispatch")))
    return meta


def cells(data):
    rejected.fixed_controls(data)
    return prior.cells(data,spec=SPEC)


def replay(root):
    prepared(root)
    return prior.replay(root,spec=SPEC)


def old_warnings():
    old=rejected.cells(json.loads((HERE/"tiny_exit.json").read_bytes()))
    cases=sorted(set(parent.old_warnings())|set(warnings(old,"dispatch"))|set(warnings(old,"guarded")))
    require(len(cases)==23,"prior warning coverage")
    return cases


def report(data):
    rows=cells(data)
    prior.report(data,spec=SPEC)
    retained=old_warnings()
    print("guarded = Rd, dispatch = Ra")
    for role in ("guarded","dispatch"):
        for (lead,ref,case),(count,pct) in warnings(rows,role).items():
            print("warning",role,lead,ref,case,count,"/ 12, %.2f%%"%pct)
        for lead,ref,case in retained:
            pair=comparisons(rows,lead,role,ref)[case]
            print("prior adverse",role,lead,ref,case,sum(x>0 for x in pair["changes"]),
                  "/ 12, %.2f%%"%pair["pct"])
        for lead in LEADS:
            for case in SIGNED:
                for site in "abc":
                    ns=[rows[role,i,site,case] for i,(_,tag,_) in enumerate(ORDERS) if tag==lead]
                    print(lead,role,site,case,"median %.3f max %.3f"%(median(ns),max(ns)),
                          ">70 ns",sum(x>70 for x in ns))


def width_sources(root):
    return dict(zip(WIDTH_LABELS,sources(root).values(),strict=True))


def proofs():
    return dict(rd=bench.digest(parent.PROOF.read_bytes()),ra=bench.digest(PROOF.read_bytes()))


def width_inputs(raw):
    norm,history=bench.history(raw)
    groups=trial.datasets(norm)
    values={n for seq,_ in groups.values() for n in seq}
    counts={k:{n:trial.divisions(n,k) for n in values} for k in WIDTH_LABELS[:2]}
    source,cases=bench.table(groups,counts)
    for label,model in (("rd",parent.Arithmetic),("ra",Arithmetic)):
        by_site={s:{n:model.divisions(s,n) for n in values} for s in LOOPS}
        check,work=bench.table(groups,by_site)
        require(check==source,"changed width candidates")
        for key,item in work.items():
            cases[key]["divisions"][label]=item["divisions"]
    return source,cases,history


def width_meta(data):
    before=json.loads(OLD.read_bytes())
    work=widths.verify_meta(before)
    require(data["plan"]==bench.digest(PLAN.read_bytes()) and data["previous"]==bench.digest(OLD.read_bytes())
            and data["order"]==[list(row) for row in WIDTH_ORDERS] and data["proof"]==proofs(),
            "width registration")
    receipt=json.loads(PROOF.read_bytes())
    baseline=json.loads(parent.PROOF.read_bytes())
    require(data["history"]==before["history"]==receipt["history"] and
            data["images"]["ra"]["runner"]==before["images"]["rd"]["runner"] and
            receipt["candidate"]==candidate.EXPECTED==data["images"]["ra"]["image"] and
            receipt["parent"]==baseline["candidate"] and receipt["faults"]==baseline["faults"]
            and receipt["forced_native"]["root_b"]==baseline["forced_native"],"width identity")
    require(tuple(data["images"])==WIDTH_LABELS and tuple(data["cases"])==tuple(before["cases"]),
            "width roles or cases")
    for role in WIDTH_LABELS[:3]:
        require(data["images"][role]==before["images"][role],"width control",role)
    for key,record in data["cases"].items():
        old=before["cases"][key]
        expected={k:old["divisions"][k] for k in WIDTH_LABELS[:3]}
        expected["ra"]=receipt["cases"][key]["divisions"]
        require(record==old | {"divisions":expected} and expected["ra"]==expected["rd"],
                "width work",key)
    return work


def width_prepared(root):
    data=json.loads((root/"inputs.json").read_bytes())
    width_meta(data)
    check_segments(root/"rd/fixture",root/"ra/fixture")
    return fixtures.confirm_files(root,data,width_sources(root),WIDTH_IMAGES)


def width_summary(data):
    require(data["cpu"]==31,"width CPU")
    return trial.observations(data,width_meta(data),WIDTH_LABELS,WIDTH_ORDERS,WIDTH_PAIRS)


def width_replay(root):
    return fixtures.replay_log(root,width_prepared(root),width_inputs)


def width_report(data):
    results=width_summary(data)
    for pair in WIDTH_PAIRS:
        scopes={"all":set(results)}
        if pair[1]=="v9":
            scopes.update(old17=trial.OLD_KEYS,prior20=fixtures.PREVIOUS)
        for label,keys in scopes.items():
            subset={k:p[pair] for k,(_,p) in results.items() if k in keys}
            bad={k:(sum(x>0 for x in v["changes"]),round(v["pct"],2))
                 for k,v in subset.items() if sum(x>0 for x in v["changes"])>=7}
            print(pair,label,Counter(v["direction"] for v in subset.values()),"7/8 or 8/8",bad)
    for key,(stats,pairs) in results.items():
        print(key," ".join(f'{v["ns"]:.3f}/{v["tail"]:.3f}' for v in stats.values()))
        print(" "," ".join(f'{a}/{b} {pairs[a,b]["pct"]:+.2f}% {pairs[a,b]["direction"]}'
                           for a,b in WIDTH_PAIRS))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("matrix",choices=("leads","widths"))
    cli.add_argument("stage",choices=("build","check","time","report","replay"))
    cli.add_argument("path",type=Path)
    args=cli.parse_args()
    root=args.path.resolve()
    if args.matrix=="widths":
        if args.stage=="build":
            fixtures.build_fixtures(root,width_sources(root),width_inputs,proofs(),PLAN,OLD,
                                    WIDTH_ORDERS,width_prepared)
        elif args.stage=="check":
            print(width_prepared(root)["proof"])
        elif args.stage=="time":
            trial.record_processes(root,31,width_prepared(root),WIDTH_ORDERS,width_summary)
        else:
            width_report(width_replay(root) if args.stage=="replay" else json.loads(root.read_bytes()))
    elif args.stage in ("report","replay"):
        report(replay(root) if args.stage=="replay" else json.loads(root.read_bytes()))
    else:
        if args.stage=="build":
            prior.build(root,spec=SPEC)
        prepared(root)
        if args.stage=="time":
            prior.measure(root,spec=SPEC)
