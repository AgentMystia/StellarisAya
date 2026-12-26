"""Does the alignment push in 12546a0 forward RAX as an argument?

Track the first incoming stack word through the actual virtual targets.
Nested calls receive new return addresses below the current private frame.
Their contract is to respect that frame, including bounds on local objects
passed by pointer. Ordinary, non-escaping SysV calls only.
"""
import bisect
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RBX, X86_REG_RSP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import command_order as co
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import command_order as co

expect,check,dis = co.expect,co.check,co.DIS
ENTRY = 0x12546A0
SAVED = ("rbp","r15","r14","r13","r12","rbx")
TABLE = {0x4561B70:0x1457000,0x456AC38:0x1248F30,0x456AC48:0x124AE10,0x456ACE8:0x1249A50}


def bindings(data,elf):
    # A successful constructor at +4a8 installs the secondary vptr at
    # +78, hence +520 in the outer object. The second vptr is primary.
    expect(data,0x1253D44,"mov rbx, rdi")
    expect(data,0x1253E32,"lea rbp, [rbx + 0x4a8]","mov rdi, rbp","mov esi, r12d",
           "mov edx, r14d","call 0x118b8a0","lea rdi, [rbx + 0x6d8]","mov esi, 1",
           "call 0x124bab0","add rsp, 0x28","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","ret")
    expect(data,0x118BBF7,"lea rax, [rip + 0x33d5f2a]","mov qword ptr [rbx + 0x78], rax")
    expect(data,0x124BB0E,"lea rax, [rip + 0x331f113]","mov qword ptr [rbx], rax")
    for start,stop,bind,load,store,field in (
            (0x1253D30,0x1253F38,0x1253D44,0x1253E32,0x1253E53,None),
            (0x118B8A0,0x118BD8B,0x118B8E7,0x118BBF7,0x118BBFE,0x78),
            (0x124BAB0,0x124BB34,0x124BAB5,0x124BB0E,0x124BB15,0)):
        code,edges,prev = co.graph(data,start,stop)
        normal, = [p for p in co.reach(start,edges) if code[p]=="ret"]
        scope = co.reach(start,edges)&co.reach(normal,prev)
        co.unique_path(code,prev,load,store)
        expect(data,bind,"mov rbx, rdi")
        for point in (bind,load,store):
            check(point in scope and normal not in co.reach(start,{p:edges[p] for p in scope if p!=point}),
                  "constructor bypass")
        for pc in scope:
            ins = co.decode(data,pc)
            if pc<bind:
                check(ins.mnemonic!="call" and not co.writes(ins,"rdi"),"lost receiver")
            if bind<pc<=store:
                check(not co.writes(ins,"rbx"),"changed receiver")
            if field is not None and pc>store:
                check(not co.direct_writes(ins,X86_REG_RBX,field,field+8),"replaced address point")
    rel = [(a,b,c) for a,b,c in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
           if a in TABLE]
    check(sorted(rel)==sorted((a,8,c) for a,c in TABLE.items()),"virtual bindings")
    expect(data,0x1457000,"cmp qword ptr [rdi + 0xd0], 0","sete cl","cmp dword ptr [rdi + 0x44], 0",
           "sete al","and al, cl","ret")
    expect(data,0x1249000,"mov rax, qword ptr [rdi]","mov rax, qword ptr [rax + 0x10]","jmp rax")
    expect(data,0x1248F38,"mov r14, rsi","mov rbx, rdi")
    for ins in dis.disasm(data[0x1248F3E:0x1248F82],0x1248F3E):
        check(not co.writes(ins,"rbx"),"receiver alias")
    expect(data,0x1248F88,"mov rsi, r14","call qword ptr [rax + 0xc0]",
           "test al, al","je 0x1248faa","mov rax, qword ptr [rbx]","mov rdi, rbx",
           "mov rsi, r14","call qword ptr [rax + 0x20]")


def dispatch(data,patched):
    # V9 may bypass +c0. Either branch keeps RAX and RDI as the address
    # point and receiver respectively, and neither allocates stack space.
    first = ("mov rax, qword ptr [rbx]","mov rdi, rbx")
    if not patched:
        expect(data,0x1248F82,*first)
        return
    expect(data,0x1248F82,"jmp 0x5910d20","nop")
    expect(data,0x124AE87,"jmp 0x3829760","nop")
    expect(data,0x5910D20,*first,"test r15, r15","jne 0x1248f88",
           "lea rcx, [rip - 0x1427326]","mov rdx, rax","sub rdx, rcx",
           "cmp rdx, 0x2dc528","ja 0x1248f88","imul r8d, edx, 0xf75df30d",
           "shr r8d, 0x18","lea rcx, [rip - 0x20e725b]","cmp dword ptr [rcx + r8*4], edx",
           "jne 0x1248f88","jmp 0x1248f9b")
    delta = 0x456AC28-(0x5910D36-0x1427326)
    index = (delta*0xF75DF30D & 0xffffffff)>>24
    check(0<=delta<=0x2dc528 and index==100 and
          struct.unpack_from("<I",data,0x5910D5B-0x20E725B+index*4)[0]==delta,"dispatch lookup")


def switches(data):
    # Both tables dispatch to the loop step or the same out-of-line call.
    # No incoming edge can skip a bound or the base materialization.
    expect(data,0x12638A3,"lea rdx, [rip + 0x2644eba]")
    expect(data,0x12638B9,"lea rsi, [rip + 0x2644fc4]")
    expect(data,0x126393B,"lea eax, [r10 - 0x2c7c]","cmp eax, 0x47","ja 0x1263c3e",
           "movsxd rax, dword ptr [rdx + rax*4]","add rax, rdx","jmp rax")
    expect(data,0x1263AC7,"add r10d, 0xffffcd87","cmp r10d, 0x58","ja 0x1263dea",
           "movsxd rax, dword ptr [rsi + r10*4]","add rax, rsi","jmp rax")
    for table,count in ((0x38A8764,72),(0x38A8884,89)):
        targets = {table+x for x in struct.unpack_from(f"<{count}i",data,table)}
        check(targets=={0x12638F0,0x1263DEA},"switch destination")
    for ins in dis.disasm(data[0x1263871:0x1263F67],0x1263871):
        pc = ins.address
        if ins.mnemonic.startswith("j") and ins.operands[0].type==X86_OP_IMM:
            dest = ins.operands[0].imm
            check(not (0x1263882<=dest<0x12638DA or 0x126393B<dest<=0x1263952 or
                       0x1263AC7<dest<=0x1263ADF),"switch entry")
            check(pc<0x1263DEA or dest>=0x1263DEA,"switch reentry")
            if pc<0x12638A3:
                check(pc==0x126387C and dest==0x1263E3B,"uninitialized switch")
        if 0x12638A3<=pc<0x1263DEA:
            check(ins.mnemonic!="call" and
                  (pc==0x12638A3 or not co.writes(ins,"rdx")) and
                  (pc==0x12638B9 or not co.writes(ins,"rsi")),"lost jump table")


def bounded(data,entry,exit_pc,regs,size,extra=None):
    """All ordinary RSP inputs are bounded local operands or addresses."""
    reserve = ("push rax",) if size==8 else (f"sub rsp, {size:#x}",)
    body = expect(data,entry,*("push "+r for r in regs),*reserve)
    expect(data,exit_pc,"add rsp, 8" if size==8 else f"add rsp, {size:#x}",
           *("pop "+r for r in reversed(regs)),"ret")
    spans = [(body,exit_pc)]
    if extra:
        spans.append(extra)
    code = {}
    for lo,hi in spans:
        for ins in dis.disasm(data[lo:hi],lo):
            code[ins.address] = ins
        check(ins.address+ins.size==hi,"incomplete stack body")
    high,addresses,calls = 0,set(),[]
    for pc,ins in code.items():
        if ins.mnemonic=="call":
            calls.append(hex(pc))
        else:
            check(not co.writes(ins,"rsp") and ins.mnemonic!="ret","stack movement")
        if ins.mnemonic.startswith("j"):
            arg = ins.operands[0]
            if arg.type==X86_OP_IMM:
                check(arg.imm==exit_pc or arg.imm in code,"stack bypass")
            else:
                check(pc in (0x1263952,0x1263ADF),"unknown branch")
        if ins.mnemonic=="nop":
            continue
        local = False
        for op in ins.operands:
            if op.type!=X86_OP_MEM:
                continue
            check(not op.mem.index or co.register(ins.reg_name(op.mem.index))!="rsp","stack index")
            check(not op.mem.base or co.register(ins.reg_name(op.mem.base))!="rsp"
                  or op.mem.base==X86_REG_RSP,"truncated stack address")
            if op.mem.base!=X86_REG_RSP:
                continue
            local = True
            offset = op.mem.disp
            check(not op.mem.index and not op.mem.segment and 0<=offset<size,"nonlocal stack address")
            if ins.mnemonic=="lea":
                addresses.add(offset)
            else:
                check(offset+op.size<=size,"stack access exceeds locals")
                high = max(high,offset+op.size)
        if not local and ins.mnemonic!="call" and any(
                co.register(ins.reg_name(r))=="rsp" for r in ins.regs_access()[0]):
            check(entry==0x1249A50 and ins.mnemonic=="mov" and ins.op_str=="rdi, rsp",
                  "unbounded stack pointer")
            addresses.add(0)
    if extra:
        check(ins.mnemonic=="jmp","thunk fallthrough")
    return dict(first_stack_argument=size+8*len(regs)+8,local_bytes=size,
                access_end=high,addresses=sorted(addresses),nested_calls=calls)


def wrapper(data):
    pc = expect(data,ENTRY,*("push "+r for r in SAVED),"push rax","mov r13, r8","mov rbx, rcx",
                "mov r14, rdx","mov r15, rsi","mov rbp, rdi","lea r12, [rdi + 0x520]",
                "mov rax, qword ptr [rdi + 0x520]","mov rdi, r12","call qword ptr [rax + 0x48]",
                "test al, al","jne 0x12547bd","lea rdi, [rbp + 0x6d8]","mov rsi, rbx",
                "call 0x1249000","test al, al","je 0x12547bd","add rbp, 0xd8",
                "mov rdi, rbp","mov rsi, rbx","call 0x1263860")
    # No address or byte of the slot is used before zeroing or discard.
    starts = set()
    for ins in dis.disasm(data[pc:0x125479E],pc):
        starts.add(ins.address)
        reads,writes = ins.regs_access()
        check(not any(co.register(ins.reg_name(r))=="rsp" for r in reads+writes)
              and ins.mnemonic not in ("ret","call"),"spill escape")
        if ins.mnemonic.startswith("j"):
            check(ins.op_str in ("0x1254743","0x125479e"),"zero bypass")
    check(0x1254743 in starts and ins.address+ins.size==0x125479E,"arithmetic end")
    expect(data,0x125479E,"mov qword ptr [rsp], 0","mov rdi, r15","mov rsi, r12",
           "mov rdx, r14","mov r8d, 0xffffffff","xor r9d, r9d","call 0xa37c90",
           "add rsp, 8",*("pop "+r for r in reversed(SAVED)),"ret")


def inspect(data,patched):
    elf = ELFFile(io.BytesIO(data))
    wrapper(data)
    bindings(data,elf)
    dispatch(data,patched)
    switches(data)
    frames = {}
    for start,stop,regs,size,extra in (
            (0x1248F30,0x1248FC3,("r15","r14","r12","rbx"),8,(0x5910D20,0x5910D6A)),
            (0x1263860,0x1263F6A,SAVED,0x2f8,None),
            (0x124AE10,0x124AF38,SAVED,0x18,(0x3829760,0x38297B5)),
            (0x1249A50,0x1249B8F,("rbp","r15","r14","r12","rbx"),0x70,None)):
        frames[hex(start)] = bounded(data,start,stop,regs,size,extra if patched else None)
    idx = co.patch.unwind.index(elf)
    calls = []
    for s in elf.iter_segments():
        if s["p_type"]!="PT_LOAD" or not s["p_flags"]&1:
            continue
        check(s["p_offset"]==s["p_vaddr"],"code address")
        for m in re.finditer(b"\xe8",data[s["p_offset"]:s["p_offset"]+s["p_filesz"]]):
            pc = s["p_offset"]+m.start()
            if pc+5+struct.unpack_from("<i",data,pc+1)[0]!=ENTRY:
                continue
            start = idx[bisect.bisect_right(idx,(pc,1<<48))-1][0]
            check(any(a==pc and op=="call" and dest==hex(ENTRY) for a,n,op,dest
                      in dis.disasm_lite(data[start:pc+5],start)),"unaligned incoming call")
            calls.append(hex(pc))
    check(len(calls)==53,"incoming sites")
    return dict(calls=calls,frames=frames,bindings={hex(k):hex(v) for k,v in TABLE.items()})


def verify(stock,product):
    report = inspect(stock,False)
    check(report==inspect(product,True),"different stack exposure")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **report,entry=hex(ENTRY),push="0x12546aa",overwrite="0x125479e",discard="0x12547bd",
                v9_dispatch_index=100,switch_sizes=[72,89],
                scope="Normal paths with the identified stable receiver tables, private stack, "
                "no incoming aliases or out-of-bounds local pointer accesses. Further callees "
                "respect caller frames. No exceptional or asynchronous observation.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
