"""Identify the indexed bit-8 and bit-29 consumers and their direct callers.

This does not infer uniqueness of an indirect target from its displacement.
A pointer already adjusted to a row or an argument passed to an unrelated
function is outside the indexed scan. Keep the unresolved non-indexed
candidate counts visible in the report.
"""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_AC_READ, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import flag_consumers as fc
    from .clear_order import graph, reach
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import flag_consumers as fc
    from clear_order import graph, reach

require,take,dis = fc.require,fc.take,fc.dis
APP,INIT = 0x9F85C0,0x9F9B30
USED,ECON,VALIDATE = 0xE9CED0,0x27454F0,0x2744580
CHECKS = (0x2744620,0x2744810,0x2744A10)
LEAVES = (0x2744EA0,0x2744EE0,0x2744F50,0x2744F90,0x2745000,0x2745060)
INCOMING = {
    0x9F8A39:INIT,0x9FA0E4:USED,0x9FA0F0:ECON,0x2745518:VALIDATE,
    **{pc:CHECKS[0] for pc in (0x2744586,0x274459D,0x27445B7,0x27445D1)},
    **{pc:CHECKS[1] for pc in (0x2744590,0x27445AA,0x27445C4,0x27445DE)},
    **{pc:CHECKS[2] for pc in (0x27445E8,0x27445F5,0x2744602,0x2744610)},
}
WRITES = {0xA25BEF:(4,0x20000100),0xE24A21:(1,64),0xEA5E17:(1,4),
          0x104BE4D:(1,2),0x1CA763F:(1,4)}
REGISTER = {0xEA5CC7,0x1CA7385,0xE9E77F}
HIGH = 0x20000100
SUMMARY = (APP,INIT,USED,ECON,VALIDATE,*CHECKS,*LEAVES)


def address_taken(elf,data):
    targets = set(SUMMARY)
    found = set()
    for seg in elf.iter_segments():
        if seg["p_type"]=="PT_LOAD" and seg["p_flags"]&1:
            found.update(fc.transfers(seg.data(),seg["p_vaddr"],targets))
    require(found=={(pc,fn,"e9" if pc==0x2744610 else "e8") for pc,fn in INCOMING.items()},
            "unexpected diagnostic entry")
    bindings = {0x44ECEC0:APP,0x44ECE78:0x44ECF58,0x44ECF60:0x3859C00}
    for section in (".rela.dyn",".rela.plt"):
        for q,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(section).data()):
            if q in bindings:
                require(k==8 and t==bindings.pop(q) and struct.unpack_from("<Q",data,q-4096)[0]==t,
                        "application slot",hex(q))
            else:
                require(t not in targets,"additional diagnostic relocation",hex(q))
    require(not bindings and data.startswith(b"16CGameApplication\0",0x3859C00),"application type")
    require(not any(s["st_value"] in targets for s in elf.get_section_by_name(".dynsym").iter_symbols()),
            "exported diagnostic entry")


def ordered(data,lo,hi,points):
    code,edges,prev = graph(data,lo,hi)
    returns = {pc for pc,s in code.items() if s=="ret"}
    require(len(returns)==1,"unexpected normal return",hex(lo))
    end, = returns
    require(end in reach(lo,edges),"missing ordinary path")
    for n,(pc,dest) in enumerate(points):
        take(dis,data,pc,f"call {dest:#x}")
        without = reach(lo,{a:b for a,b in edges.items() if a!=pc})
        require(pc in code and end not in without and not any(q in without for q,_ in points[n+1:]),
                "bypassed initialization phase",hex(pc))
        require(pc not in reach(pc+5,edges),"repeated diagnostic",hex(pc))
    return hex(end)


def routes(data,elf):
    address_taken(elf,data)
    idx = dict(fc.unwind.index(elf))
    base,info = fc.unwind._info(elf)
    records = {}
    for lo in SUMMARY:
        record = info._parse_entry_at(idx[lo]-base)
        require(record["initial_location"]==lo,"wrong unwind entry",hex(lo))
        records[lo] = lo+record["address_range"]
    app_return = ordered(data,APP,records[APP],((0x9F8A39,INIT),))
    sequence = ((0x9F9B8E,0xE89E70),(0x9FA0E4,USED),(0x9FA0F0,ECON))
    init_return = ordered(data,INIT,records[INIT],sequence)
    take(dis,data,0x9FA0DF,"call 0xe9cf90","call 0xe9ced0",
         "mov rdi, qword ptr [rip + 0x40cb358]","call 0x27454f0","call 0x9fd630")
    take(dis,data,0x27454F5,"mov r15d, dword ptr [rdi + 0x4c]","test r15d, r15d",
         "jle 0x2745526","mov r14, rdi","xor ebx, ebx")
    take(dis,data,0x2745510,"mov rax, qword ptr [r14 + 0x40]","mov rdi, qword ptr [rax + rbx*8]",
         "call 0x2744580","add rbx, 1","cmp r15, rbx","jne 0x2745510","pop rbx","pop r14","pop r15","ret")
    # Validate the four mode arguments, including the final tail call.
    c = list(dis.disasm(data[VALIDATE:records[VALIDATE]],VALIDATE))
    require(c[-1].address==0x2744610 and c[-1].mnemonic=="jmp","wrong diagnostic tail")
    modes = []
    for j,i in enumerate(c):
        require(not i.group(CS_GRP_RET) and (not i.group(CS_GRP_JUMP) or i.address==0x2744610),
                "unexpected mode control",hex(i.address))
        if i.mnemonic not in ("call","jmp"):
            continue
        require(i.address in INCOMING and i.op_str==hex(INCOMING[i.address]),"unbound diagnostic")
        prev = c[j-2] if i.mnemonic=="jmp" else c[j-1]
        if i.mnemonic=="jmp":
            require(c[j-1].mnemonic=="pop" and c[j-1].op_str=="rbx","tail stack")
        require(prev.mnemonic in ("mov","xor") and prev.op_str in ("esi, esi","esi, 1","esi, 2","esi, 3"),
                "unexpected mode",hex(i.address))
        modes.append((i.operands[0].imm,0 if prev.op_str=="esi, esi" else int(prev.op_str[-1])))
    require(sorted(modes)==[(target,m) for target in CHECKS for m in range(4)],"diagnostic modes")
    return records,dict(app_return=app_return,initializer_return=init_return,slot="0x44ecec0",
                        once=[hex(pc) for pc,_ in sequence],direct_edges=len(INCOMING),
                        unreferenced_leaves=list(map(hex,LEAVES)))


def operands(data,regions):
    indexed,ambiguous = {},{}
    for lo,hi in regions:
        end = lo
        for pc,n,op,args in dis.disasm_lite(data[lo:hi],lo):
            end = pc+n
            if op in ("lea","nop") or "[" not in args or " + 0x" not in args or "rip" in args:
                continue
            ins = fc.code_at(data,pc)
            for arg in ins.operands:
                if arg.type!=X86_OP_MEM or not arg.access&CS_AC_READ:
                    continue
                m = arg.mem
                if not m.base or m.base==X86_REG_RIP or m.disp<0:
                    continue
                if not any(k%176 in (169,171) for k in range(m.disp,m.disp+arg.size)):
                    continue
                if not m.index:
                    if ins.reg_name(m.base)!="rsp":
                        ambiguous[hex(pc)] = op
                    continue
                require(m.scale==1 and not m.segment and 168<=m.disp<172 and m.disp+arg.size<=172,
                        "unclassified indexed address",hex(pc))
                indexed[pc] = ins
        require(end==hi,"truncated high-bit scope",hex(lo))
    return indexed,ambiguous


def analyze(data,extra):
    elf = ELFFile(io.BytesIO(data))
    frames,ordering = routes(data,elf)
    ranges,_,_ = fc.ranges(data,elf)
    sites,ambiguous = operands(data,ranges+extra)
    sensitive,neutral,marks,initializers,readers = {},{},[],[],[]
    for pc,i in sorted(sites.items()):
        left,right = i.operands
        addr = left if left.type==X86_OP_MEM else right
        offset = addr.mem.disp-168
        after = pc+i.size
        if i.mnemonic=="test":
            require(addr.type==X86_OP_MEM and right.type==X86_OP_IMM,"variable flags test")
            m = (right.imm << (offset*8))&HIGH
            if not m:
                continue
            if pc in (0x5910F00,0x5910F40):
                require(m==0x20000000 and right.imm==m,"unexpected skip test")
                continue
            require(m in (0x100,0x20000000),"unknown high bit test")
            sensitive[pc] = m
        elif i.mnemonic=="or":
            require(left.type==X86_OP_MEM and right.type==X86_OP_IMM,"wrong writer")
            if (left.size,right.imm) in ((4,0x20000000),(4,HIGH)):
                fc.insensitive(data,after,{"flags"})
                (marks if right.imm!=HIGH else readers).append(pc)
            else:
                require(WRITES.get(pc)==(left.size,right.imm),"other indexed OR",hex(pc))
                initializers.append(pc)
        elif pc in REGISTER:
            initializers.append(pc)
        elif pc in (0x2744EC2,0x2744F78):
            require(i.mnemonic=="mov" and i.op_str.startswith("eax, dword ptr") and offset==0,"shift input")
            take(dis,data,after,"shr eax, 7","not eax","and eax, 2","ret")
            sensitive[pc] = 0x100
        else:
            require(i.mnemonic in ("mov","xor") and left.type==X86_OP_REG and left.size==4
                    and right.type==X86_OP_MEM and right.size==4 and offset==0,"other consumer",hex(pc))
            reg = fc.register(i.reg_name(left.reg))
            live = {reg+".1",reg+".2"}
            if i.mnemonic=="xor":
                live.add("flags")
            neutral[hex(pc)] = fc.insensitive(data,after,live,high=True)
    require(len(marks)==49 and readers==[0xA25BEF] and len(neutral)==7,"changed high-bit census")
    require(set(initializers)==REGISTER|{0xEA5E17,0x1CA763F,0x104BE4D},"registration inventory")
    owners = {}
    for pc,mask in sensitive.items():
        fn, = [lo for lo,hi in frames.items() if lo<=pc<hi]
        require((fn==USED and mask==0x20000000) or (fn in CHECKS+LEAVES and mask==0x100),
                "unexpected high-bit observer",hex(pc))
        owners[hex(pc)] = hex(fn)
    require(len(owners)==14 and sensitive.get(0xE9CF23)==0x20000000,"unclassified high reader")
    return dict(routines=len(ranges),routes=ordering,owners=owners,neutral=neutral,
                separate=list(map(hex,initializers)),
                nonindexed_candidates=dict(sorted(Counter(ambiguous.values()).items())),
                nonindexed_sites=list(ambiguous))


def verify(stock,product):
    report = analyze(stock,[])
    require(report==analyze(product,[(0x3829680,0x3829B00),(0x5910000,0x5910F61)]),
            "different high-bit consumers")
    return dict(images=[hashlib.sha256(x).hexdigest() for x in (stock,product)],**report,
                scope="Direct indexed displacement on the four flag bytes in table-reference frames. "
                      "Normal entries and direct transfers, no second app initialization, callbacks "
                      "or alternate entries to the diagnostic routines after that phase. Nonindexed, "
                      "rebased, implicit and indirectly passed addresses require separate arguments.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
