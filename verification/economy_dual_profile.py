"""Reconcile group lengths with the exact v21b helper PCs and the old trace."""
from collections import Counter
from pathlib import Path
import json

from patcher import V21B,build
from . import economy_dual as d,scan_refinement as scans
from .root_flow import require


ROOT=Path(__file__).resolve().parents[2]/"build/static-recompile"
PROOF=Path(__file__).resolve().parents[1]/"evidence/v21b-ui-profile.json"


def verify():
    archive=json.loads(PROOF.read_bytes())
    folder=ROOT/"live/eq02pUI"
    image=(ROOT/"candidates/v21b/stellaris").read_bytes()
    meta=json.loads((folder/"identity.json").read_bytes())
    require(meta["image"]==build.digest(image)==V21B==archive["image"] and
            meta["save"]==archive["save"] and meta["date"]=="2310.03.25","selection version")
    require(len(json.loads((folder/"full.select.json").read_bytes()))==65,"selection size")
    trace=(folder/"full.tsv").read_bytes()
    inputs=(folder/"full.tsv.inputs").read_bytes()
    require(build.digest(trace)==archive["raw"] and build.digest(inputs)==archive["positions"],"trace")
    lines=trace.decode().splitlines()
    header=lines[0].split()[1:]
    profile=dict(zip(header[::2],header[1::2],strict=True))
    require(profile["lost"]=="0" and int(profile["period_ns"])==archive["sample_period_ns"],"lost")
    observed=Counter()
    for line in lines[1:]:
        if line.startswith("#"):
            continue
        _,tid,mod,pc=line.split("\t")
        if tid==profile["pid"] and mod=="main":
            observed[int(pc,16)]+=1
    out={}
    for name,(_,entry,cut,hit,miss) in d.SITES.items():
        h=scans.immediate(scans.instructions(image,entry,cut)[0])
        code=list(scans.DIS.disasm(image[h:h+100],h))
        cur=d.CUR[name]
        start=next(j for j,i in enumerate(code) if i.mnemonic=="sub")
        restore=next(j for j,i in enumerate(code) if i.mnemonic=="lea")
        require(code[start].op_str=="rcx, 0x10" and code[restore].op_str=="rcx, [rcx + 0x10]",
                "reduced limit")
        group={i.address:i for i in code[start+1:restore+1]}
        require(all(not (i.regs_access()[1] and any(i.reg_name(r) in ("rcx","ecx","cx","cl","ch")
                  for r in i.regs_access()[1])) for i in code[start+1:restore]),"changed group limit")
        require(sum(i.mnemonic=="cmp" and f"[rsi + {cur}" in i.op_str for i in group.values())==4,
                "group width")
        lengths=Counter()
        points=Counter()
        for ln in inputs.decode().splitlines():
            key,phase,pc,n,pos=ln.split()
            if key!=name or phase!="group":
                continue
            require(int(pc,16) in group and 0<=int(pos)<=int(n)<=0x7fffffff,"wrong economic group")
            lengths[int(n)]+=1
            points[int(pc,16)]+=1
        require(not points-observed and sum(lengths.values())==archive["phases"][name]["group"],
                "unmatched sample PC")
        out[name]=dict(helper=hex(h),counts=dict(lengths),points={hex(k):v for k,v in points.items()})
    return dict(image=V21B,period=archive["sample_period_ns"],groups=out)


if __name__=="__main__":
    print(json.dumps(verify(),sort_keys=True,indent=1))
