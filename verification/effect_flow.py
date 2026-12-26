"""Resolve the computed transfers on the two resolution-effect paths.

An indexed table is trusted only if the bound and sign extension dominate
its dispatch, the entire table is read-only, all entries are instruction
boundaries and the base register has the required value on every path.
"""
import argparse
from collections import defaultdict,deque
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from .contracts import register
    from .root_flow import require,take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from contracts import register
    from root_flow import require,take


DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
PROPOSE,ADOPT = 0x29F93B0,0x29FDCE0
# start, end, final transfer, table LEAs, range checks, default edges,
# in-range successors and the registers carrying the computed addresses.
BODIES = {
    PROPOSE: (0x29F99B0,0x29F99AB,
              (0x29F941F,0x29F9430),(0x29F94B9,0x29F9685),
              (0x29F97C2,0x29F9980),(0x29F9470,0x29F9980),
              ("r8","r10"),"rsi","esi","r11","r11d"),
    ADOPT: (0x29FF328,0x29FEFFE,
            (0x29FDE92,0x29FDEA3),(0x29FDEDF,0x29FE0B8),
            (0x29FE22F,0x29FE3D9),(0x29FDF00,0x29FE3D9),
            ("r12","r9"),"rax","eax","r15","r15d"),
}


def linear(code,prev,lo,hi):
    """Every instruction through hi must be reached through its predecessor."""
    pc = lo
    while pc<hi:
        nxt = pc+code[pc].size
        require(prev[nxt]=={pc},"guard bypass",hex(nxt),sorted(map(hex,prev[nxt])))
        pc = nxt
    require(pc==hi,"unaligned end")


def dataflow(entry,code,graph,loads):
    """Must analysis. Join by agreement. Calls preserve only nonvolatile copies."""
    queue = deque([entry])
    known = {entry:{}}
    while queue:
        pc = queue.popleft()
        i = code[pc]
        values = known[pc].copy()
        if pc in loads:
            name,addr = loads[pc]
            values[name] = addr
        elif i.mnemonic=="call":
            values = {k:v for k,v in values.items() if k in ("rbx","rbp","r12","r13","r14","r15")}
        elif (i.mnemonic=="mov" and all(v.type==X86_OP_REG and v.size==8 for v in i.operands)):
            dest,source = [i.reg_name(v.reg) for v in i.operands]
            if source in values:
                values[dest] = values[source]
            else:
                values.pop(dest,None)
        else:
            for reg in i.regs_access()[1]:
                values.pop(register(i.reg_name(reg)),None)
        for nxt in graph[pc]:
            merged = values if nxt not in known else {k:v for k,v in known[nxt].items()
                                                       if values.get(k)==v}
            if known.get(nxt)!=merged:
                known[nxt] = merged
                queue.append(nxt)
    return known


def analyze(data,elf,entry):
    end,goal,leas,checks,defaults,pair,bases,reg,low,other,otherlow = BODIES[entry]
    code = {i.address:i for i in DIS.disasm(data[entry:end],entry)}
    require(code[max(code)].size+max(code)==end,"incomplete body")
    loads,dispatch,report = {},{},[]
    spans = []
    for n,(lea,start,default,base,size) in enumerate(zip(leas,checks,defaults,bases,(72,89),strict=True)):
        i = code[lea]
        require(i.mnemonic=="lea" and i.op_str.startswith(base+", [rip + ") and
                not i.operands[1].mem.index and i.addr_size==8,"invalid table LEA")
        address = lea+i.size+i.disp
        loads[lea] = base,address
        last = address+4*size
        spans.append((address,last))
        seg, = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                s["p_vaddr"]<=address and last<=s["p_vaddr"]+s["p_filesz"]]
        require(seg["p_flags"]==4 and seg["p_vaddr"]==seg["p_offset"],"unprotected table")
        targets = [address+d for d in struct.unpack_from(f"<{size}i",data,address)]
        require(set(targets)==set(pair) and set(targets)<=code.keys(),"unexpected table edge")
        # Both LEA r32 and ADD r32 zero the upper half. JA catches the
        # wraparound produced when a selector is below the lower bound.
        index = reg if n==0 else other
        index32 = low if n==0 else otherlow
        first = f"lea {low}, [{other} - 0x2c7c]" if n==0 else f"add {otherlow}, 0xffffcd87"
        load = take(DIS,data,start,first,f"cmp {index32}, {size-1:#x}",f"ja {default:#x}")
        jump = take(DIS,data,load,f"movsxd {reg}, dword ptr [{base} + {index}*4]",
                    f"add {reg}, {base}")
        take(DIS,data,jump,"jmp "+reg)
        dispatch[jump] = set(targets)
        report.append(dict(table=hex(address),entries=size,load=hex(load),jump=hex(jump),
                           continue_indices=[k for k,d in enumerate(targets) if d==pair[0]]))
    for p,_,_ in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        require(not any(a-8<p<b for a,b in spans),"relocated table")
    graph,prev = defaultdict(set),defaultdict(set)
    for pc,i in code.items():
        if i.group(CS_GRP_JUMP):
            if i.operands[0].type==X86_OP_IMM:
                if pc==0x29F99AB:
                    require(i.mnemonic=="jmp" and i.op_str=="0x172b5d0","wrong proposal tail")
                else:
                    graph[pc].add(i.operands[0].imm)
            else:
                require(pc in dispatch,"unknown computed transfer")
                graph[pc].update(dispatch[pc])
        if i.mnemonic not in ("jmp","ret","int3","ud2"):
            if pc+i.size!=end or i.mnemonic!="call" or i.op_str not in ("0x801890","0x973af0"):
                graph[pc].add(pc+i.size)
        for nxt in graph[pc]:
            require(nxt in code,"invalid transfer",hex(pc),hex(nxt))
            prev[nxt].add(pc)
    values = dataflow(entry,code,graph,loads)
    for row,start,lea in zip(report,checks,leas,strict=True):
        load = int(row["load"],16)
        base,addr = loads[lea]
        linear(code,prev,start,int(row["jump"],16))
        require(values.get(load,{}).get(base)==addr,"unconfirmed table base",hex(load))
    require(goal in values,"unreachable effect")
    if entry==ADOPT:
        take(DIS,data,0x29FEFA1,"cmp byte ptr [r15 + 0x4d9], 0","je 0x29ff003",
             "mov rdi, qword ptr [rsp + 0x38]","call 0x147d830","mov rbx, rax",
             "mov rax, qword ptr [rax]","mov rdi, rbx","call qword ptr [rax + 0x90]",
             "test al, al","je 0x29ff003","lea rax, [rip + 0x20d06c9]",
             "mov rdi, qword ptr [rax]","call 0xbca7d0","mov rbp, rax",
             "mov rdi, qword ptr [rsp + 0x10]","call 0x16bfd60","mov rdi, rbp","mov rsi, rax",
             "mov edx, dword ptr [rsp + 4]","call 0x1331ef0","test al, al","je 0x29ff003",
             "mov rdi, rbx","mov esi, dword ptr [rsp + 4]","call 0xd50390")
        linear(code,prev,0x29FEFA1,goal)
    else:
        take(DIS,data,0x29F9980,"mov rbx, qword ptr [rbx + 0xb8]","mov rdi, r14","call 0x16bfd60",
             "mov ecx, dword ptr [r12 + 0x20]","mov rdi, r15","mov rsi, rbx","mov rdx, rax",
             "add rsp, 8","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","jmp 0x172b5d0")
        linear(code,prev,0x29F9980,goal)
    return dict(reachable=len(values),goal=hex(goal),dispatch=report)


def verify(stock,release):
    results = []
    for image in stock,release:
        elf = ELFFile(io.BytesIO(image))
        result = {hex(e):analyze(image,elf,e) for e in BODIES}
        a,b = result.values()
        require([r["continue_indices"] for r in a["dispatch"]]==
                [r["continue_indices"] for r in b["dispatch"]],"different selectors")
        results.append(result)
    require(results[0]==results[1],"different effect flow")
    return results[0]


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
