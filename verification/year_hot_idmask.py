"""Prove a register-only alternative for the 24-bit object-index idiom.

This script inspects the stock image and the two existing stock PC streams.
The alternative is decoded in memory. No candidate is written or executed.
"""
import json
import re

from capstone.x86_const import X86_OP_IMM,X86_OP_REG

from patcher import ORIGINAL,build
from . import register_machine as rm
from .root_flow import require
from .year_hot_origins import HERE,Frames,profile,count


MASK = (1<<24)-1
LIMIT = 24
# The REX byte may start one byte inside the preceding instruction. Sorting
# raw hits is only a prefilter. Each selected interval must decode from its FDE.
PATTERN = re.compile(rb"[\x44\x41\x45]?\x89[\xc0-\xff](?:\x41?\x81[\xe0-\xe7]|\x25)\xff\xff\xff\x00")


def registers(ins):
    return [ins.reg_name(a.reg) for a in ins.operands if a.type==X86_OP_REG]


def shape(first,last):
    require(first.mnemonic=="mov" and last.mnemonic=="and" and
            first.address+first.size==last.address and not any(first.prefix) and not any(last.prefix),
            "wrong instruction pair")
    dst,src = registers(first)
    require(dst in rm.SHORT and src in rm.SHORT and src!=dst and "esp" not in (dst,src)
            and registers(last)==[dst] and last.operands[1].type==X86_OP_IMM
            and last.operands[1].imm==MASK,"not a 24-bit register copy")
    return dst,src


def alternate(first,last):
    dst,src = shape(first,last)
    encoding = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
    d,s = (encoding.index(rm.SHORT[t]) for t in (dst,src))
    # C7 /0 and B8+rd carry the same 32-bit immediate. Select the one
    # matching the original length. The second instruction is AND r/m32,r32.
    prefix = bytes([0x41]) if d>=8 else b""
    immediate = MASK.to_bytes(4,"little")
    constant = prefix+(bytes([0xb8]) if last.size==5 else bytes([0xc7,0xc0+(d&7)]))+immediate
    rex = 0x40+(4 if s>=8 else 0)+(1 if d>=8 else 0)
    body = constant+(bytes([rex]) if rex!=0x40 else b"")+bytes([0x21,0xc0+(s&7)*8+(d&7)])
    require(len(body)==first.size+last.size,"wrong encoded width")
    left,right = rm.DIS.disasm(body,first.address)
    require(left.mnemonic=="mov" and registers(left)==[dst] and
            left.operands[1].type==X86_OP_IMM and left.operands[1].imm==MASK and
            right.mnemonic=="and" and registers(right)==[dst,src] and
            right.address+right.size==last.address+last.size,"bad alternative")
    return left,right


def prove(first,last):
    left,right = alternate(first,last)
    with rm.Arena() as a:
        def result(one,two):
            state = rm.State.entry()
            for op in (one,two):
                state.execute(a,op)
            require(set(state.flags)==set(rm.FLAGS)-{"af"},"unexpected defined flags")
            return state
        stock = result(first,last)
        candidate = result(left,right)
        a.check("registers_flags",rm.inv(candidate.equals(stock)))
        wrong = bytearray(left.bytes)
        wrong[left.imm_offset+2] ^= 128
        bad, = rm.DIS.disasm(wrong,left.address)
        a.check("lost_bit23",rm.inv(result(bad,right).equals(stock)),"sat")
        return a.answers


def report():
    raw = (HERE.parent.parent/"bootstrap/stellaris").read_bytes()
    require(build.digest(raw)==ORIGINAL,"wrong input")
    refs = json.loads((HERE/"evidence/register-traffic.json").read_bytes())["profiles"]
    streams = list(map(profile,refs))
    require([r["tag"] for r in refs]==["st17sqA","st20s2A"],"wrong observations")
    den = [r["split"]["main"] for r in refs]
    candidates = []
    for match in PATTERN.finditer(raw,build.RX_START,build.RX_END):
        pc = match.start()
        ops = list(rm.DIS.disasm(match.group(),pc))
        if len(ops)!=2:
            continue
        a,b = count(streams,[x.address for x in ops])
        if a or b:
            candidates.append((-min(a*den[1],b*den[0]),pc,a,b))
    frames = Frames(raw)
    sites,proofs = {},{}
    interiors = set()
    for score,pc,a,b in sorted(candidates)[:LIMIT]:
        fn = frames.routine(pc)
        require(score<0 and fn and pc in fn.code and pc in fn.reached,"unconfirmed extent",hex(pc))
        copy = fn.code[pc]
        mask = fn.code[pc+copy.size]
        dst,src = shape(copy,mask)
        require(fn.pred[mask.address]=={pc},"branch bypasses copy")
        key = dst+"_"+src
        if key not in proofs:
            proofs[key] = prove(copy,mask)
        first,last = alternate(copy,mask)
        end = mask.address+mask.size
        interiors.update(range(pc+1,end))
        sites[hex(pc)] = dict(parent=hex(fn.start),stop=hex(end),copy=copy.size,constant=first.size,
                              spec=key,samples=[a,b],indirect=fn.unresolved,
                              old=build.digest(raw[pc:end]),new=build.digest(bytes(first.bytes+last.bytes)))
    edges,extra = frames.incoming(interiors)
    require(not edges and not any(v for k,v in extra.items() if k!="embedded"),
            "other interior address",list(map(hex,edges)),extra)
    return dict(original=ORIGINAL,sites=sites,checks=proofs,edges=extra,denominators=den,
                streams=[r["trace"] for r in refs],raw_matches=len(candidates),
                raw_samples=[sum(t[i] for t in candidates) for i in (2,3)],
                confirmed=[sum(q["samples"][i] for q in sites.values()) for i in (0,1)])


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
