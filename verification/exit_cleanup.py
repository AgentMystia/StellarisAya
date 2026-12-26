"""Trace synchronous throw edges in the capacity caller of four searches.

Calls that never return to their successor can still run a landing pad.
Model the complete local cleanup graph with only the exception object,
proven saved frame addresses and private string fields. All other volatile
values, including the selector and incoming flags, are initially unknown.
The external allocator, localized-result destructor and ABI unwinder are
contracts. No premise about the existence of a very long game string is
needed for the local argument.
"""
import bisect
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import sys

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RSP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import postcall, retain_flow as abi, search
    from .contracts import register
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import postcall, retain_flow as abi, search
    from contracts import register


dis,unwind,check,take = abi.dis,abi.unwind,abi.check,abi.take
START,PADS,END = 0x14E72B0,0x14E8AF6,0x14E8FD2
THROW,RESUME,TERMINATE = 0x800460,0x801890,0x973AF0
DROP,FREE = 0x3507F30,0x34A1470
SAVED = {"rbx","rbp","r12","r13","r14","r15"}
SLOTS = {0x10,0x50,0x88,0xC0,0xF8}
FAILURES = {
    0x14E8686:(0x14E8E28,0x50),0x14E8AE5:(0x14E8E28,0x50),
    0x14E8813:(0x14E8C03,0xC0),0x14E8AF1:(0x14E8C03,0xC0),
}


def stack_address(operand):
    check(operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RSP and
          not operand.mem.index and not operand.mem.segment,"nonlocal cleanup operand")
    return operand.mem.disp


def caller_addresses(data,code):
    """An offset is known at a join iff every predecessor supplies it."""
    body = take(data,START,*abi.SPILLS,"sub rsp, 0x128")
    take(data,0x14E72F6,"add rsp, 0x128",*abi.RESTORE[:-1],"jmp 0x14e5fe0")
    take(data,0x14E8ACC,"add rsp, 0x128",*abi.RESTORE)
    before = {}
    work = [(body,{})]
    while work:
        pc,incoming = work.pop()
        if pc in (0x14E72F6,0x14E8ACC):
            continue
        if pc in before:
            incoming = {k:v for k,v in incoming.items() if before[pc].get(k)==v}
            if incoming==before[pc]:
                continue
        before[pc] = incoming
        check(body<=pc<PADS and pc in code,"ordinary entry into cleanup",hex(pc))
        i = code[pc]
        op = i.mnemonic
        after = dict(incoming)
        if op=="call":
            if i.op_str==hex(THROW):
                continue
            after = {k:v for k,v in after.items() if k in SAVED}
        else:
            for r in i.regs_access()[1]:
                check(register(i.reg_name(r))!="rsp","frame moved",hex(pc))
                after.pop(register(i.reg_name(r)),None)
            if op in ("mov","lea"):
                dst,src = i.operands
                if dst.type==X86_OP_REG and dst.size==8:
                    target = i.reg_name(dst.reg)
                    if op=="lea" and src.mem.base==X86_REG_RSP:
                        after[target] = stack_address(src)
                    if op=="mov" and src.type==X86_OP_REG and i.reg_name(src.reg) in incoming:
                        after[target] = incoming[i.reg_name(src.reg)]
        if op.startswith("j"):
            check(i.operands[0].type==X86_OP_IMM,"indirect capacity jump")
            work.append((i.operands[0].imm,after))
        if op not in ("jmp","ret","ud2","int3"):
            work.append((pc+i.size,after))
    return before


def cleanup(code,pad,action,known):
    """At each conditional release link pointer, inline buffer and owner.

    A taken non-inline edge creates one obligation to release that slot.
    A second release without its own check, a leaked conditional obligation
    or a second use of that slot all reject the input. Only the incoming
    exception pointer may reach resume or the terminating handler.
    """
    initial = {k:("addr",v) for k,v in known.items() if k in SAVED}
    initial["rax"] = ("exception",0)
    work = [(pad,initial,None,(),frozenset())]
    reached,exits = set(),set()
    while work:
        pc,regs,due,trace,path = work.pop()
        check(pc not in path,"cleanup cycle")
        path = path|{pc}
        state = (pc,tuple(sorted(regs.items())),due,trace,path)
        if state in reached:
            continue
        reached.add(state)
        check(pc in code and PADS<=pc<END,"outside landing pad")
        i = code[pc]
        nxt = pc+i.size
        op = i.mnemonic
        regs = dict(regs)
        if op in ("jmp","call"):
            check(i.operands[0].type==X86_OP_IMM,"indirect cleanup control")
        if op=="jmp":
            nxt = i.operands[0].imm
        elif op in ("mov","lea"):
            dst,src = i.operands
            check(dst.type==X86_OP_REG and dst.size==8 and src.size==8,"cleanup operand width")
            target = i.reg_name(dst.reg)
            check(target!="rsp","cleanup moved frame")
            if src.type==X86_OP_REG:
                source = i.reg_name(src.reg)
                check(op=="mov" and source in regs,"unknown cleanup register",source,hex(pc))
                regs[target] = regs[source]
            else:
                offset = stack_address(src)
                check(0<=offset<=0x120,"outside local frame")
                regs[target] = ("addr" if op=="lea" else "field",offset)
        elif op=="cmp":
            lhs,rhs = i.op_str.split(", ")
            check(lhs=="rsi" and regs.get(lhs,("",))[0]=="field","missing pointer")
            owner = regs[lhs][1]-16
            check(owner in SLOTS and regs.get(rhs)==("addr",owner+32),"wrong inline buffer",hex(pc))
            branch = code[nxt]
            check(branch.mnemonic in ("je","jne") and due is None,"invalid ownership test")
            follow,jump = nxt+branch.size,branch.operands[0].imm
            equal,external = (jump,follow) if branch.mnemonic=="je" else (follow,jump)
            work.extend(((equal,regs,None,trace,path),(external,regs,owner,trace,path)))
            continue
        elif op=="add":
            check(i.op_str=="rdx, 1" and due is not None and regs.get("rdx")==("field",due+32),
                  "wrong string capacity")
            regs["rdx"] = ("extent",due)
        elif op=="call":
            target = i.operands[0].imm
            if target in (RESUME,TERMINATE):
                check(regs.get("rdi")==("exception",0) and due is None,"lost original exception")
                check(target==(TERMINATE if action else RESUME),"wrong exception exit")
                exits.add(trace)
                continue
            check(target in (FREE,DROP),"unknown cleanup call")
            if target==FREE:
                check(due in SLOTS and regs.get("rdi")==("addr",due)
                      and regs.get("rsi")==("field",due+16) and regs.get("rdx")==("extent",due),
                      "wrong release fields",hex(pc))
                owner = due
                due = None
            else:
                check(due is None and regs.get("rdi") in (("addr",0x50),("addr",0xC0)),
                      "wrong localization owner")
                owner = regs["rdi"][1]
            check(not any(slot==owner for _,slot in trace),"repeated cleanup")
            trace += ((target,owner),)
            regs = {k:v for k,v in regs.items() if k in SAVED}
        else:
            raise ValueError("unsupported cleanup instruction",hex(pc),op)
        work.append((nxt,regs,due,trace,path))
    check(exits,"no cleanup exit")
    return exits


def exits(data,elf,code):
    """Bind both no-return edges to their ownership state before allocation."""
    abi.bindings(data,elf)  # personality, __cxa_begin_catch, terminate and resume
    symbols = {THROW:"_ZSt20__throw_length_errorPKc",0x801F30:"_Znwm",0x800400:"_ZdlPv"}
    required = {}
    for pc,name in symbols.items():
        op = next(dis.disasm(data[pc:pc+15],pc))
        check(op.mnemonic=="jmp" and op.op_str.startswith("qword ptr [rip + "),"capacity import")
        required[pc+op.size+op.disp] = name
    rel = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    actual = {r["r_offset"]:syms.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()
              if r["r_info_type"]==7 and r["r_offset"] in required}
    check(actual==required and len(actual)==3,"capacity symbol binding")
    take(data,TERMINATE,"push rax","call 0x8020d0","call 0x8028a0")
    take(data,0x34A1410,"push rax","test rsi, rsi","je 0x34a146c",
         "cmp dword ptr [rdi], 1","jne 0x34a1463")
    take(data,0x34A1463,"mov rdi, rsi","pop rax","jmp 0x801f30")
    take(data,FREE,"cmp dword ptr [rdi], 1","jne 0x34a1476","ret",
         "mov rdi, rsi","jmp 0x800400")
    # Both blocks zero the allocator tag. A large nonnegative signed
    # length is at least 16; length + 1 cannot wrap a 64-bit register.
    # Thus new uses the caller's return PC, after POP cancels PUSH.
    taken = {}
    for pc,ins in code.items():
        if pc<PADS and ins.mnemonic.startswith("j"):
            taken.setdefault(ins.operands[0].imm,set()).add(pc)
    for start,slot,dst,src,small,test,err,alloc in (
            (0x14E8637,0x50,0x10,"r15",0x14E869C,0x14E8675,0x14E8ADE,0x14E8686),
            (0x14E87A7,0xC0,0x88,"rbx",0x14E882A,0x14E87FF,0x14E8AEA,0x14E8813)):
        extra = ("lea r12, [rsp + 0xa8]",) if dst==0x88 else ()
        end = take(data,start,f"lea rdi, [rsp + {slot:#x}]",
                   f"mov edx, {0x15 if dst==0x10 else 0x14:#x}","xor ecx, ecx","xor r8d, r8d",
                   "call 0x3508370",f"mov {src}, qword ptr [rsp + {slot:#x}]",
                   f"mov rax, qword ptr [rsp + {slot+8:#x}]","movsxd rbp, eax",*extra,
                   f"mov dword ptr [rsp + {dst:#x}], 0",f"mov qword ptr [rsp + {dst+8:#x}], 0",
                   f"mov qword ptr [rsp + {dst+16:#x}], r12","cmp ebp, 0xf",f"jbe {small:#x}",
                   "test eax, eax",f"js {err:#x}","lea rsi, [rbp + 1]",
                   f"lea rdi, [rsp + {dst:#x}]","xor edx, edx","call 0x34a1410")
        check(end==alloc+5 and taken.get(err)=={test} and
              not any(start<p<end or err<p<err+12 for p in taken),"failure block bypass")
        take(data,err,f"lea rdi, [rip + {0x382A4F1-err-7:#x}]","call 0x800460")
    check(data[0x382A4F1:0x382A509]==b"basic_string::_M_create\0","error literal")


def inspect(stock,data,sites):
    elf = ELFFile(io.BytesIO(data))
    active, = [s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_EH_FRAME"]
    header = elf.get_section_by_name(".eh_frame_hdr")
    check(active["p_vaddr"]==header["sh_addr"] and active.data()==header.data(),"active capacity frames")
    table = unwind.index(elf)
    check(table==sorted(table),"unordered frame index")
    base,info = unwind._info(elf)
    def owner(pc):
        return table[bisect.bisect_right(table,(pc,1<<40))-1]
    start,offset = owner(START)
    f = info._parse_entry_at(offset-base)
    check(start==f["initial_location"]==START and START+f["address_range"]==END,
          "capacity range")
    abi.personality(data,base,f)
    rows = abi.actions(data,f.lsda_pointer,END-START)
    code = {i.address:i for i in dis.disasm(stock[START:END],START)}
    check(max(code)+code[max(code)].size==END,"capacity decode")
    exits(data,elf,code)
    original = bytearray(stock[START:END])
    for _,pc,hi,_,_ in sites.values():
        original[pc-START:hi-START] = data[pc:hi]
    check(original==data[START:END],"unrelated capacity edit")
    before = caller_addresses(data,code)
    def decode(pc):
        return next(dis.disasm(data[pc:pc+15],pc))
    _,calls,_,_ = postcall.walk(decode,postcall.seeds(sites),"arbitrary")
    check(FAILURES.keys()<=calls.keys() and
          not any(v&postcall.SAVED for v in calls.values()),"unproved exceptional registers")
    layout = abi.abi.prologue(data,START)
    check(layout[0]==352,"wrong original frame")
    results = {}
    groups = Counter()
    for pc,i in code.items():
        if i.mnemonic!="call":
            continue
        point = pc+i.size-1
        check(owner(point)==(START,offset) and unwind._state(f,point)==layout,
              "exceptional recovery",hex(pc))
        landings = [(START+p if p else None,action)
                    for x,y,p,action in rows if x<=point-START<y]
        check(len(landings)<=1,"multiple handlers")
        if not landings:
            check(i.op_str==hex(FREE),"unexpected unprotected call",hex(pc))
            groups["deallocator_gap"] += 1
            results[hex(pc)] = "deallocator_gap"
            continue
        pad,action = landings[0]
        if pc in FAILURES:
            check((pad,action)==(FAILURES[pc][0],0),"wrong failure pad",hex(pc))
        if pad is None:
            groups["no_local_handler"] += 1
            results[hex(pc)] = None
            continue
        check(pc in before,"unreachable throwing call",hex(pc))
        paths = cleanup(code,pad,action,before[pc])
        if pc in FAILURES:
            check(paths=={((DROP,FAILURES[pc][1]),)},"wrong failure owner",hex(pc))
        groups["terminate" if action else "resume"] += 1
        results[hex(pc)] = [hex(pad),action,len(paths)]
    check(len(rows)==63 and len(results)==146 and groups==dict(
          resume=49,terminate=3,no_local_handler=82,deallocator_gap=12),"capacity call inventory")
    return dict(calls=len(results),post_search_calls=len(calls),regions=len(rows),categories=dict(groups),
                pads=len({p for _,_,p,_ in rows if p}),landing_by_call=results)


def verify(stock,product):
    sites = {n:s for n,s in postcall.patch.SITES.items() if s[0]=="capacity"}
    check(len(sites)==4,"capacity selection")
    for site in sites.values():
        loop = search.verify(dis,stock,product,site)
        search.verify_entry(dis.disasm(stock[START:END],START),site[1],loop)
    check(stock[DROP:0x3508362]==product[DROP:0x3508362],"changed localization release")
    original = inspect(stock,stock,sites)
    actual = inspect(stock,product,sites)
    check(original==actual,"capacity landing mismatch")
    return dict(stock=hashlib.sha256(stock).hexdigest(),release=hashlib.sha256(product).hexdigest(),
                **original,failure_owner={hex(k):hex(v) for k,(_,v) in FAILURES.items()},
                scope="Synchronous C++ throws. Stable caller locals and ABI. Cleanup calls return "
                      "normally. No new allocation result is owned on a failed operator new. "
                      "No claim a negative length occurs in the game.")


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
