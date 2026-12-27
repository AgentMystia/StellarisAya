"""All tag bytes at ordinary returns and at the first failing load after dispatch."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from unittest.mock import patch

from patcher import build
from . import blocks,trigger_tag as tag
from . import trigger_operator_audit as prior,trigger_operator_cases as cases
from .root_flow import require


op = tag.operator


def sources():
    files = (Path(__file__),Path(tag.__file__),tag.PLAN,op.CERT)
    return {str(p.relative_to(op.ROOT)):build.digest(p.read_bytes()) for p in files}


def tags(machines):
    totals = Counter()
    for value in range(256):
        normal = [q.full(971,1,1,value) for q in machines]
        require(all(x==normal[0] for x in normal) and normal[0][0]==cases.RETURN and
                normal[0][1]["rax"]==1,"changed tag",value)
        with patch.object(cases,"ITEM",blocks.END):
            faults = [q.full(971,1,1,value) for q in machines]
        branch = tag.ZERO if value==0 else tag.BOOL if value==1 else tag.TAIL
        require(all(x==faults[0] for x in faults) and faults[0][0] is None and
                faults[0][1]["rip"]==blocks.B+branch,"fault state changed",value)
        totals["normal"] += 1
        totals["first_fault"] += 1
    return totals


def controls(raw):
    control = cases.Query(raw)
    out = {}
    for name,(guard,split,value) in tag.MUTANTS.items():
        mutant = cases.Query(tag.edited(raw,guard,split))
        if name=="flags":
            with patch.object(cases,"ITEM",blocks.END):
                a,b = (q.full(1,0,0,value) for q in (control,mutant))
            require(a[0] is b[0] is None and a[2:]==b[2:] and
                    [k for k in a[1] if a[1][k]!=b[1][k]]==["eflags"],"lost flag control")
        else:
            a,b = (q.full(1,0,0,value) for q in (control,mutant))
            require(a[0]==cases.RETURN and b[0]==cases.THROW,"lost dispatch control",name)
        out[name] = dict(tag=value,pc=[hex(x[1]["rip"]-blocks.B) for x in (a,b)],
                         flags=[hex(x[1]["eflags"]) for x in (a,b)])
    return out


def profile(cert):
    rows = {}
    for date,row in cert["annual"].items():
        pc = {int(k,16):v for k,v in row["pc"].items()}
        rows[date] = dict(main=row["main"],parent=row["parent"],high=row["high_path"],
                         guard=sum(pc.get(a,0) for a in range(tag.TAG,tag.BOOL)),
                         boolean_call=pc.get(0x2d7dbd1,0),
                         after_call=sum(pc.get(a,0) for a in range(0x2d7dbd4,0x2d7dbec)))
    return rows


def audit(original,j):
    cert = json.loads(op.CERT.read_bytes())
    require(cert["sources"]==prior.sources(),"unrecognized previous proof")
    result = dict(sources=sources(),annual=profile(cert),images={})
    machines = []
    for name,path,identity in (("A",original,op.ORIGINAL),("J",j,op.J.identity)):
        raw = path.read_bytes()
        require(build.digest(raw)==identity,"input changed")
        changed = tag.edited(raw)
        changes = []
        start = 0
        for lo,hi in ((tag.TAG,tag.BOOL),(op.START,op.LOW),(tag.UPPER,op.HIGH_JOIN)):
            require(raw[start:lo]==changed[start:lo],"unrelated changes")
            changes.extend(hex(pc) for pc in range(lo,hi) if raw[pc]!=changed[pc])
            start = hi
        require(raw[start:]==changed[start:],"suffix changed")
        before,after = tag.inspect(raw,False),tag.inspect(changed,True)
        require(before["visible"]==after["visible"]==cert["images"][name]["before"]["visible"] and
                before["frame"]==after["frame"],"caller or unwind change")
        result["images"][name] = dict(before=before,after=after,changes=changes)
        checks = tag.proof(raw,changed)
        require(result.setdefault("checks",checks)==checks,"different algebra")
        if name=="A":
            result["controls"] = controls(raw)
        machines.extend((cases.Query(raw),cases.Query(changed)))
    result["parent"] = cases.compare(machines)
    result["tags"] = tags(machines)
    return result


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--original",type=Path,default=op.A_PATH)
    cli.add_argument("--candidate",type=Path,default=op.J_PATH)
    args = cli.parse_args()
    print(json.dumps(audit(args.original,args.candidate),indent=1))
