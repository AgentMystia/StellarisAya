"""Offline attribution of 16 length/cursor pairs on two specific 27144646 builds.

No operand is loaded from the simulated or live object's memory. n and cursor at
a PC are a residence observation. Neither is an execution or search histogram.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from .controlled_history import require

SPECS = {
    "econ_category": ("rcx","rdx"),
    "econ_resource": ("rcx","rdi"),
    "combine": ("rbx","rdx"),
    "scale": ("rdx","rdi"),
    "ship_a": ("r9","rax"),
    "ship_b": ("r11","rdi"),
    "flag": ("rcx","rax"),
    "cap_dd": ("rax","rdx"),
    "cap_de": ("rcx","rdx"),
    "cap_fc": ("rdx","rdi"),
    "cap_179": ("rdx","rdi"),
    **{f"cost_{k}":("rax","rcx") for k in range(1,6)}
}
LIMITS = (8,32,64,128,256,512)
INVALID = 2**64-1


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":")).encode()


def verified(stock,release):
    """Check the physical length by the back edge, load address by the CMP operand."""
    from verification import year_hot_v9 as hot
    from capstone.x86_const import X86_OP_MEM
    regions,sites = hot.regions(stock,release)
    result = {}
    for name,(limit,cursor) in SPECS.items():
        entry = int(sites[name]["start"],16)
        helper = int(sites[name]["helper"],16)
        end, = [hi for lo,hi,_,key in regions if lo==helper and key==name]
        loop = list(hot.DIS.disasm(stock[entry:entry+40],entry,count=5))
        op = loop[0]
        factor = 1 if name=="flag" else 4
        width = 2 if name=="flag" else 4
        field = op.operands[0]
        require([i.mnemonic for i in loop]==["cmp","je","add","cmp","jne"] and
                field.type==X86_OP_MEM and field.size==width and not field.mem.disp and
                op.reg_name(field.mem.index)==cursor and field.mem.scale*factor==width and
                loop[2].op_str==f"{cursor}, {factor}" and loop[3].op_str==f"{limit}, {cursor}" and
                loop[4].op_str==hex(entry),"nonstandard caller "+name)
        stop = loop[-1].address+loop[-1].size
        jump = next(hot.DIS.disasm(release[entry:entry+8],entry))
        require(jump.mnemonic=="jmp" and jump.op_str==hex(helper),"unrelated helper")
        body = hot.scans.instructions(release,helper,end)
        require(body[0].mnemonic=="cmp" and body[0].op_str==
                ("ecx, 8" if name=="flag" else f"{limit}, 0x20"),"wrong helper entry")
        checks = []
        for i in body:
            # Reject partial writes as well as writes to the full length.
            _,written = i.regs_access()
            require(not aliases(limit).intersection(i.reg_name(k) for k in written),
                    "helper changes bound")
            if aliases(cursor).intersection(i.reg_name(k) for k in written):
                require(i.mnemonic in ("lea","add") and i.op_str.startswith(cursor+", "),
                        "ambiguous cursor definition")
                checks.append(hex(i.address))
            if i.mnemonic in ("cmp","movdqu") and any(v.type==X86_OP_MEM for v in i.operands):
                mem, = [v.mem for v in i.operands if v.type==X86_OP_MEM]
                require(i.reg_name(mem.index)==cursor and mem.scale==field.mem.scale and
                        mem.base==field.mem.base and mem.disp%width==0, "different table layout")
        require(checks and any(i.mnemonic=="cmp" and i.op_str==loop[3].op_str for i in body),
                "missing helper back edge")
        result[name] = dict(family=sites[name]["family"],unit=factor,limit=limit,cursor=cursor,
                            stock=[entry,stop],dispatch=[entry,entry+jump.size],helper=[helper,end],
                            checks=checks,stock_code=digest(stock[entry:stop]),branch_code=
                            digest(release[entry:entry+jump.size]),helper_code=digest(release[helper:end]))
    return result


def aliases(reg):
    if reg[1:].isdigit():
        return {reg+suffix for suffix in ("","d","w","b")}
    return {reg,"e"+reg[1:],reg[1:],reg[1]+"l",reg[1]+"h"} if reg[-1]=="x" else {reg,"e"+reg[1:],reg[1:],reg[1:]+"l"}


def segments(spec,label):
    require(label in ("A","R") and set(spec)==set(SPECS),"wrong image roster")
    ranges = sorted((q[which][0],q[which][1],name,which)
                    for name,q in spec.items()
                    for which in (["stock"] if label=="A" else ["dispatch","helper"]))
    require(all(0<a<b for a,b,_,_ in ranges) and all(x[1]<=y[0] for x,y in zip(ranges,ranges[1:])),
            "mixed sample regions")
    return ranges


def header(spec):
    text = ["/* Generated from the two verified images. */",
            "static inline uint64_t tag_at(uint64_t pc, uint64_t release, const greg_t *g) {"]
    for label in ("A","R"):
        text.append("    if (release == "+str(int(label=="R"))+") {")
        for a,b,name,which in segments(spec,label):
            v = spec[name]
            n,pos = ["g[REG_"+v[k].upper()+"]" for k in ("limit","cursor")]
            text.append(f"        if (pc >= {a:#x} && pc < {b:#x}) return mark({n}, {pos}, {v['unit']});")
        text.append("    }")
    text.extend(["    return 0;", "}", ""])
    return "\n".join(text).encode("ascii")


def mark(n,cursor,unit):
    require(unit in (1,4),"undefined stride")
    if n<=0 or n%unit or cursor<0 or cursor%unit or cursor>n or n//unit>=1<<31:
        return INVALID
    return ((n//unit)<<32)|(cursor//unit)


def bucket(length):
    return bisect_right(LIMITS,length)


def aggregate(spec,label,rows):
    """ rows are (file offset in executable, 64-bit tag, multiplicity). """
    records = {name:Counter() for name in spec}
    result = {name:dict(points=0,invalid=0,head=0,end=0,body=0,sources=Counter(),
                        bins=[0]*(len(LIMITS)+1)) for name in spec}
    regions = segments(spec,label)
    starts = [r[0] for r in regions]
    for pc,word,count in rows:
        require(0<=word<=INVALID and count>0,"invalid encoding")
        j = bisect_right(starts,pc)-1
        if j<0 or pc>=regions[j][1]:
            require(word==0,"orphan measurement")
            continue
        lo,hi,name,which = regions[j]
        item = result[name]
        item["points"] += count
        item["sources"][which] += count
        if word==INVALID:
            item["invalid"] += count
            continue
        n,pos = divmod(word,1<<32)
        require(0<n<1<<31 and 0<=pos<=n,"missing or invalid length")
        item["head" if pos==0 else "end" if pos==n else "body"] += count
        item["bins"][bucket(n)] += count
        records[name][n] += count
    for name,obj in result.items():
        lengths = sorted(records[name].items())
        obj.update(lengths=[[k,v] for k,v in lengths],sha256=digest(canonical(lengths)))
    audit(result)
    return result


def audit(summary):
    require(set(summary)==set(SPECS),"missing samples")
    for row in summary.values():
        lengths = row["lengths"]
        require(row["sha256"]==digest(canonical(lengths)) and
                all(0<n<1<<31 and v>0 for n,v in lengths) and
                all(r[0]<s[0] for r,s in zip(lengths,lengths[1:])), "changed lengths")
        counts = [0]*(len(LIMITS)+1)
        for n,v in lengths:
            counts[bucket(n)] += v
        require(counts==row["bins"] and
                row["head"]+row["end"]+row["body"]==sum(counts)==row["points"]-row["invalid"]
                and row["points"]==sum(row["sources"].values()) and
                all(row[k]>=0 for k in ("invalid","head","end","body")), "invalid denominator")
    return sum(r["points"] for r in summary.values())


if __name__=="__main__":
    arg = ArgumentParser(description=__doc__)
    arg.add_argument("stock",type=Path)
    arg.add_argument("release",type=Path)
    arg.add_argument("--header",action="store_true")
    opts = arg.parse_args()
    spec = verified(opts.stock.read_bytes(),opts.release.read_bytes())
    if opts.header:
        print(header(spec).decode(),end="")
    else:
        print(json.dumps(spec,indent=1,sort_keys=True))
