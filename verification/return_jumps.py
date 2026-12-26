"""Six local switches and one dynamic tail reached by dirty return lanes.

Assume ordinary frame entry and ABI calls. A switch uses a signed 32-bit
displacement relative to one immutable RIP-relative table. Keep every
entry, including repeated destinations. Never turn a virtual tail into
an empty set of possible successors.
"""
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if __package__:
    from . import postcall as p
    from .flag_consumers import code_at, dis, unwind
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import postcall as p
    from flag_consumers import code_at, dis, unwind
    from root_flow import require, take


# Guard start, LEA, unsigned maximum, default. JA excludes all negative
# encodings as well as positive overflow. The two byte guards zero-extend
# only after comparing the very same byte.
SWITCH = {
    0x10FD021:(0x10FD00F,0x10FCF9B,3,0x10FD06C),
    0x18B3183:(0x18B3168,0x18B3175,13,0x18B2F79),
    0x1A76793:(0x1A76777,0x1A76785,5,0x1A767B6),
    0x1E7AA27:(0x1E7AA08,0x1E7AA19,3,0x1E7AAAF),
    0x2132571:(0x2132552,0x2132563,3,0x21325FF),
    0x2138842:(0x2138823,0x2138834,3,0x21388B8),
}
TAIL = 0x2711D5A
# Other computed jumps in these frames have already removed the frame.
TAILS = {
    0x1E7AA7A:(0x1E7AA73,"mov rax, qword ptr [rdi]","pop rbx","pop r14","pop rbp",
               "jmp qword ptr [rax + 0x18]"),
    0x21383F5:(0x21383DE,"mov rax, qword ptr [r14]","mov rdi, r14","add rsp, 0x528",
               "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp",
               "jmp qword ptr [rax + 0x40]"),
    TAIL:(0x2711D4F,"sub rcx, -0x80","add rsp, 8","pop rbx","pop r14","jmp qword ptr [rcx]"),
    0x2711DBC:(0x2711DB1,"add rcx, 0x78","add rsp, 8","pop rbx","pop r14","jmp qword ptr [rcx]"),
}


def guard(data,code,jump):
    start,lea,n,default = SWITCH[jump]
    dest,base = "rax","rcx"
    if jump==0x10FD021:
        base = "r14"
        at = take(dis,data,start,"mov eax, dword ptr [rsp + 4]",f"cmp eax, {n}",
                  f"ja {default:#x}","mov eax, eax")
    elif jump==0x18B3183:
        at = take(dis,data,start,"add al, 0xff",f"cmp al, {n:#x}",f"ja {default:#x}","movzx eax, al")
    elif jump==0x1A76793:
        dest,base = "rcx","rdx"
        at = take(dis,data,start,"add bpl, 0xfb",f"cmp bpl, {n}",f"ja {default:#x}","movzx ecx, bpl")
    else:
        field = {0x1E7AA27:"r14 + 0x4e0",0x2132571:"r15 + 0x970",0x2138842:"r14 + 0x970"}[jump]
        at = take(dis,data,start,f"mov eax, dword ptr [{field}]",f"cmp rax, {n}",f"ja {default:#x}")
    require(start in code and lea in code and default in code and jump in code,"switch layout",hex(jump))
    op = code[lea]
    end = take(dis,data,lea,f"lea {base}, [rip + {op.disp:#x}]")
    if base!="r14":
        require(at==lea,"unexpected base gap",hex(lea))
        at = end
    at = take(dis,data,at,f"movsxd {dest}, dword ptr [{base} + {dest}*4]",f"add {dest}, {base}")
    require(at==jump,"switch end",hex(jump))
    take(dis,data,jump,f"jmp {dest}")
    return end+op.disp


def control(data,code,jump,dests):
    # Check all local edges, including edges from blocks not reached by
    # the dirty-lane traversal. An entry inside a guard invalidates its bound.
    pred = defaultdict(set)
    first,last = min(code),max(code)+code[max(code)].size
    for pc,i in code.items():
        if i.group(CS_GRP_JUMP):
            arg = i.operands[0]
            if arg.type==X86_OP_IMM:
                if arg.imm in code:
                    pred[arg.imm].add(pc)
                else:
                    require(i.mnemonic=="jmp" and not first<=arg.imm<last,
                            "unaligned or external branch",hex(pc))
            elif pc==jump and dests:
                for q in dests:
                    require(q in code,"not a local instruction",hex(q))
                    pred[q].add(pc)
            else:
                require(pc in TAILS,"unexpected indirect jump",hex(pc))
                start,*body = TAILS[pc]
                require(take(dis,data,start,*body)==pc+i.size,"tail boundary",hex(pc))
        if i.mnemonic!="jmp" and not i.group(CS_GRP_RET):
            pred[pc+i.size].add(pc)
    protected = [(SWITCH[jump][0],jump)] if dests else []
    protected.extend((ops[0],q) for q,ops in TAILS.items() if q in code)
    if jump==TAIL:
        require(pred[0x2711D4F]=={0x2711D4C,0x2711DAF},"dynamic receiver")
        protected.extend(((0x2711D45,0x2711D4C),(0x2711DA2,0x2711DAF)))
    for start,end in protected:
        for q in code:
            if start<q<=end:
                require(len(pred[q])==1 and all(at+code[at].size==q for at in pred[q]),
                        "bypass guard",hex(q))
    if jump!=0x10FD021:
        return
    # R14 is hoisted out of both loops. Track its exact LEA as a must
    # property. Any other write, even a partial or conditional one,
    # loses the fact. Calls preserve R14 under the ABI.
    producer = SWITCH[jump][1]
    succ = defaultdict(set)
    for dest,ps in pred.items():
        for pc in ps:
            succ[pc].add(dest)
    seen,work = set(),[(first,False)]
    while work:
        q,bound = state = work.pop()
        if state in seen or q not in code:
            continue
        seen.add(state)
        i = code[q]
        if any(p.register(i.reg_name(reg))=="r14" for reg in i.regs_access()[1]):
            bound = q==producer
        work.extend((n,bound) for n in succ[q])
    require((jump,True) in seen and (jump,False) not in seen,"unbound R14")


def recover(data):
    elf = ELFFile(io.BytesIO(data))
    index = unwind.index(elf)
    addr,info = unwind._info(elf)
    loads = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD"]
    def mapped(lo,hi,flags):
        segs = [s for s in loads if s["p_vaddr"]<hi and s["p_vaddr"]+s["p_memsz"]>lo]
        require(len(segs)==1 and segs[0]["p_flags"]==flags and
                segs[0]["p_vaddr"]==segs[0]["p_offset"]<=lo and
                hi<=segs[0]["p_vaddr"]+segs[0]["p_filesz"],"load mapping",hex(lo))
    # Bind the relocation sections to the loader's actual RELA arrays.
    dynamic, = (s for s in elf.iter_segments() if s["p_type"]=="PT_DYNAMIC")
    tags = {t.entry.d_tag:t.entry.d_val for t in dynamic.iter_tags()}
    require(not {"DT_TEXTREL","DT_REL","DT_RELR"}&tags.keys() and
            tags["DT_RELAENT"]==24 and tags["DT_PLTREL"]==7,"relocation format")
    first = len(data)
    for name,at,size in ((".rela.dyn","DT_RELA","DT_RELASZ"),(".rela.plt","DT_JMPREL","DT_PLTRELSZ")):
        section = elf.get_section_by_name(name)
        require(section["sh_addr"]==section["sh_offset"]==tags[at] and
                section["sh_size"]==tags[size],"relocation source")
        first = min(first,min(q for q,_,_ in struct.iter_unpack("<QQq",section.data())))
    out,bases = {},{}
    for jump in (*SWITCH,TAIL):
        lo,offset = index[bisect_right(index,(jump,1<<48))-1]
        frame = info._parse_entry_at(offset-addr)
        hi = lo+frame["address_range"]
        require(lo==frame["initial_location"] and lo<=jump<hi<=first,"frame",hex(jump))
        mapped(lo,hi,5)
        code = {i.address:i for i in dis.disasm(data[lo:hi],lo)}
        require(max(code)+code[max(code)].size==hi and jump in code,"frame decode",hex(jump))
        if jump in SWITCH:
            table = bases[jump] = guard(data,code,jump)
            count = SWITCH[jump][2]+1
            mapped(table,table+4*count,4)
            require(table+4*count<=first,"relocated table",hex(table))
            out[jump] = tuple(table+n for n in struct.unpack_from(f"<{count}i",data,table))
        control(data,code,jump,out.get(jump,()))
    take(dis,data,0x2711D3C,"call 0xb5f590","test al, al","je 0x2711d5c",
         "mov rdi, qword ptr [rbx + 0xa30]","mov rcx, qword ptr [rdi]")
    take(dis,data,0x2711DA2,"mov rdi, qword ptr [rbx + 0xa30]","mov rcx, qword ptr [rdi]",
         "test rax, rax","je 0x2711d4f")
    return out,bases


def targets(data):
    return recover(data)[0]


# Begin with every bit above AL dirty, independent of the return-flow
# inventory. Replay to the first switch or tail only. The enclosing
# analysis handles all successors, later calls and outward returns.
SOURCES = {
    0x10FD021:((0x10FD04E,0x1826300),(0x10FD058,0x18264A0)),
    0x18B3183:((0x18B30CB,0x1AA29C0),),
    0x1A76793:((0x1A7676C,0xB58A20),),
    0x1E7AA27:((0x1E7A9C5,0xB60880),),
    0x2132571:((0x213252B,0x1BB15E0),),
    0x2138842:((0x21384BB,0x1BB15E0),),
    TAIL:((0x2711D3C,0xB5F590),),
}


def lanes(data):
    # Local import keeps targets() independent of the caller traversal.
    if __package__:
        from . import return_flow as flow
    else:
        import return_flow as flow
    decode = lru_cache(None)(lambda q:code_at(data,q))
    result = {}
    for jump,sources in SOURCES.items():
        reaching = set()
        for caller,callee in sources:
            start = take(dis,data,caller,f"call {callee:#x}")
            pending,seen,stores = [(start,flow.RAX-flow.AL)],{},set()
            while pending:
                pc,d = pending.pop()
                if d<=seen.get(pc,set()):
                    continue
                seen[pc] = d = d|seen.get(pc,set())
                i = decode(pc)
                after = flow.stack_step(i,d,stores)
                if i.group(CS_GRP_JUMP) and i.operands[0].type!=X86_OP_IMM:
                    require(pc==jump and not (d&p.access(i)[0]),"different dispatch",hex(pc))
                    reaching |= d
                    continue
                if i.mnemonic=="call":
                    after = {x for x in after if x in p.SAVED or isinstance(x,tuple)}
                    if i.operands[0].type==X86_OP_IMM and i.operands[0].imm==flow.PASS:
                        after |= d&flow.RAX
                if after:
                    pending.extend((q,after) for q in flow.edges(i))
            require(jump in seen,"missing dirty path",hex(caller))
        if jump==TAIL:
            require(reaching==flow.RAX-flow.AL,"virtual tail residue")
        result[hex(jump)] = dict(sources=[hex(q) for q,_ in sources],
            dirty=sorted(x if isinstance(x,str) else f"{x[0]}{x[1]:+#x}" for x in reaching))
    return result


def tails(data,table):
    # The RCX switch preserves high RAX. Four case arms pass it through
    # an entire epilogue and a jump, then the new frame overwrites RAX
    # before any branch, call or read. The shared return retains it.
    cases = {0x1A76795:0xB58C10,0x1A767C1:0xB58E00,0x1A767E0:0xB58FF0,0x1A767FF:0xB591E0}
    require(set(table)==set(cases)|{0x1A767B6},"tail arms")
    restore = ("add rsp, 8","pop rbx","pop r14","pop r15","pop rbp")
    take(dis,data,0x1A767B6,*restore,"ret")
    for q,fn in cases.items():
        take(dis,data,q,f"mov rdi, qword ptr [rip + {0x4ACB560-q-7:#x}]","mov rsi, rbx",
             "mov rdx, r15","mov rcx, r14",*restore,f"jmp {fn:#x}")
        take(dis,data,fn,"push rbp","push r15","push r14","push r13","push r12","push rbx",
             "sub rsp, 0x78","mov r14, rcx","mov r15, rdx","mov r12, rsi","mov r13, rdi",
             "mov qword ptr [rsp + 8], 0",f"lea rax, [rip + {0x551B2C0-fn-42:#x}]")
    # This caller ignores even the low byte. A dynamic callee could
    # still observe its incoming high bits before this continuation.
    take(dis,data,0x270F48E,"call 0x2711ca0","mov rax, qword ptr [rip + 0x2598256]")
    return {hex(q):hex(t) for q,t in cases.items()}


def verify(stock,product):
    tables,bases = recover(stock)
    require((tables,bases)==recover(product),"different switch edges")
    residues = lanes(stock)
    require(residues==lanes(product),"different dispatch inputs")
    arms = tails(stock,tables[0x1A76793])
    require(arms==tails(product,tables[0x1A76793]),"different switch arms")
    return dict(switches={hex(j):dict(table=hex(bases[j]),maximum=SWITCH[j][2],
                default=hex(SWITCH[j][3]),targets=list(map(hex,d))) for j,d in tables.items()},
                entries=sum(map(len,tables.values())),distinct=len(set().union(*tables.values())),
                at_dispatch=residues,direct_tails_overwriting_rax=arms,
                shared_return_preserving_upper_rax="0x1a767c0",
                dynamic_tail=dict(pc=hex(TAIL),slot="0x80",receiver="[rbx+0xa30]",
                    caller_overwriting_return="0x270f493",
                    open="Upper RAX reaches the tail. Dynamic target and its internal uses remain open."),
                scope="Ordinary frame entry, ABI calls, private nonaliased frame slots and stable "
                      "memory. Equal AL, arbitrary upper RAX at the eight calls. Dispatch only, "
                      "excluding subsequent effects and exception entries.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
