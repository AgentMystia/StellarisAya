"""Functional and control-flow contracts for event RNG in the three ELFs.

Verify closed machine routines for arbitrary matching machine states.
Exercise native calls separately on a small set of independent recorded
answers and deliberately branch-sensitive event inputs. A local absence
of RNG calls does not prove future decisions remain equal by itself.
"""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as U
from unicorn import x86_const as X

if __package__:
    from patcher import build as patch
    from . import effects,random_event_fixture as sim,random_oracles as oracle
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from blocks import patch
    import effects
    import random_event_fixture as sim
    import random_oracles as oracle

check = sim.check
DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
V9 = "da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975"
ENTRIES = (
    0x348D110,0x348D140,0x34979B0,0x348D190,0x348D280,0x348D290,
    0x348D240,0x348D1C0,0x348D210,0x348D250,0x348D270,0x348D1A0,
    0x3497C80,0x348D1D0,0x3497DC0,0x3497A50,0x348D2A0,0x348D2B0,
    0x348D220,0x348D260)
NAMES = ("construct","reseed","stream_construct","set_counter","counter","stream",
         "u32","i31","u64","fixed","float","int","ordered_int","int64","ordered_int64",
         "peek","equal","copy","unsigned_int","ordered_int64_wrapper")
STEPS = {6:1,7:1,8:2,9:2,10:1,11:1,12:1,13:2,14:2,18:1,19:2}
ADVANCE = {0x3497A4C:1,0x3497ACA:1,0x3497B62:2,0x3497C08:2,0x3497C66:1,
           0x3497CC8:1,0x3497E56:2}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data,pc):
    op = next(DIS.disasm(data[pc:pc+15],pc,1),None)
    check(op is not None,"decode",hex(pc))
    return op


def mapped(elf,a,b,flags):
    loads = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
             s["p_vaddr"]<b and a<s["p_vaddr"]+s["p_memsz"]]
    check(len(loads)==1,"overlapping or missing LOAD",hex(a))
    seg = loads[0]
    check(seg["p_flags"]==flags and seg["p_vaddr"]==seg["p_offset"]<=a and
          b<=seg["p_vaddr"]+seg["p_filesz"],"unexpected address mapping",hex(a))


def expect(data,pc,*ops):
    for text in ops:
        op = decode(data,pc)
        check((op.mnemonic+" "+op.op_str).strip()==text,"instruction",hex(pc),text)
        pc += op.size
    return pc


def expression(op,x,y):
    """Canonicalize only commutative operations. Each node is a 32-bit
    word. In particular, do not reorder shifts or apply associativity."""
    if op in ("xor","add","imul","and") and repr(y)<repr(x):
        x,y = y,x
    return op,x,y


def derive_word(data,start,advance,masked):
    """Independently lift the straight-line word routines. Reject
    every read of an undefined register or a different memory operand.
    """
    counter,stream = "dword ptr [rdi]","dword ptr [rdi + 4]"
    values = {counter:"counter",stream:"stream"}
    writes = []
    pc = start
    while True:
        i = decode(data,pc)
        pc += i.size
        check(pc<=start+96,"unterminated word computation")
        if i.mnemonic=="ret":
            check(not i.operands,"unexpected return")
            break
        def location(op):
            if op.type==X86_OP_REG and op.size==4:
                return i.reg_name(op.reg)
            check(op.type==X86_OP_MEM and op.size==4 and i.reg_name(op.mem.base)=="rdi" and
                  not op.mem.index and not op.mem.segment and op.mem.disp in (0,4),
                  "word address",hex(i.address))
            return counter if op.mem.disp==0 else stream
        def read(op):
            if op.type==X86_OP_IMM:
                return op.imm&sim.MASK
            key = location(op)
            check(key in values,"unexpected word source",key)
            return values[key]
        dst,*src = i.operands
        key = location(dst)
        if dst.type==X86_OP_MEM:
            check(key==counter and i.mnemonic=="mov","unexpected word store")
            writes.append(key)
        else:
            check(key!="edi","word receiver changed")
        if i.mnemonic=="mov" and len(src)==1:
            values[key] = read(src[0])
        else:
            check(i.mnemonic in ("add","imul","and","xor","shr","shl") and
                  (len(src)==1 or (len(src)==2 and i.mnemonic=="imul")),
                  "word computation",hex(i.address),i.mnemonic)
            lhs = src[0] if len(src)==2 else dst
            values[key] = expression(i.mnemonic,read(lhs),read(src[-1]))
    expected = expression("add",expression("imul","counter",0xb5297a4d),"stream")
    for shift,op,literal in (("shr","add",0x68e31da4),("shl","imul",0x1b56c4e9),
                             ("shr","imul",0x92d68ca2)):
        expected = expression("xor",expected,expression(shift,expected,8))
        expected = expression(op,expected,literal)
    high = expression("shr",expected,8)
    # The last multiplier is even. Clearing bit 0 of its product is
    # redundant, and high has zero in bit 31. Thus masking the product
    # before the final XOR equals masking its result with 0x7fffffff.
    if masked:
        expected = expression("and",expected,0x7ffffffe)
    check(values["eax"]==expression("xor",expected,high),"word expression",hex(start))
    new = expression("add","counter",1) if advance else "counter"
    check(writes==([counter] if advance else []) and values[counter]==new,"word state transition")
    return dict(address=hex(start),advance=int(advance),maximum=0x7fffffff if masked else sim.MASK)


def core(stock,image):
    """Close each entry under branches and calls with an explicit
    continuation. Induction on instruction count preserves register
    results, memory writes and synchronous faults. A draw of the small
    temporary in construct/reseed does not advance the caller's stream.
    """
    elf = ELFFile(io.BytesIO(image))
    mapped(elf,patch.RX_START,patch.RX_END,5)
    seen = set()
    receipts = {}
    for n,(start,name) in enumerate(zip(ENTRIES,NAMES,strict=True)):
        work = [(start,(),())]
        states,ends = set(),set()
        while work:
            pc,returns,writes = work.pop()
            state = pc,returns,writes
            if state in states:
                continue
            states.add(state)
            check(len(returns)<3 and len(writes)<=1 and
                  (0x348D110<=pc<0x348D2C0 or 0x3497990<=pc<0x3497E90),"escaped RNG",hex(pc))
            i = decode(stock,pc)
            seen.add(pc)
            after = pc+i.size
            check(stock[pc:after]==image[pc:after],"changed RNG instruction",hex(pc))
            check(i.mnemonic not in ("syscall","rdtsc","rdrand","rdseed","int"),"external RNG")
            for op in i.operands:
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and i.mnemonic!="nop":
                    src = after+op.mem.disp
                    mapped(elf,src,src+4,4)
                    check(i.mnemonic=="mulss" and op.size==4 and
                          stock[src:src+4]==image[src:src+4]==struct.pack("<f",2**-31),
                          "float normalization")
            if pc in ADVANCE:
                check(i.mnemonic=="mov" and i.op_str.startswith("dword ptr [rdi], "),"counter write")
                writes += (pc,)
            if i.mnemonic=="ret":
                if returns:
                    work.append((returns[-1],returns[:-1],writes))
                else:
                    ends.add(writes)
                continue
            if i.mnemonic=="call" or i.mnemonic.startswith("j"):
                check(i.operands[0].type==X86_OP_IMM,"indirect RNG transfer")
                work.append((i.operands[0].imm,returns+((after,) if i.mnemonic=="call" else ()),writes))
                if i.mnemonic in ("call","jmp"):
                    continue
            work.append((after,returns,writes))
        check(len(ends)==1,"branch-dependent draw count",name)
        updates, = ends
        check(sum(ADVANCE[k] for k in updates)==(1 if n<=1 else STEPS.get(n,0)),"draw count",name)
        receipts[name]=dict(start=hex(start),advance=STEPS.get(n,0),
                            counter_store=list(map(hex,updates)),temporary=n<=1)
    for pc,reg,step in ((0x3497A49,"ecx",1),(0x3497AC7,"ecx",1),(0x3497B5F,"ecx",2),
                        (0x3497BEE,"esi",2),(0x3497C63,"eax",1),(0x3497CC5,"edx",1),
                        (0x3497E52,"r11d",2)):
        expect(image,pc,f"add {reg}, {step}")
    expect(image,0x348D118,"mov qword ptr [rdi], 0","mov dword ptr [rsp + 8], esi",
           "mov dword ptr [rsp + 0xc], 0x5ea6ba9f","lea rdi, [rsp + 8]","call 0x3497a10",
           "mov dword ptr [rbx], eax")
    expect(image,0x348D148,"mov dword ptr [rsp + 8], esi","mov dword ptr [rsp + 0xc], 0x5ea6ba9f",
           "lea rdi, [rsp + 8]","call 0x3497a10","mov dword ptr [rbx], eax")
    lifted = [derive_word(image,p,advance,masked) for p,advance,masked in (
        (0x3497A10,True,False),(0x3497A50,False,False),(0x3497A90,True,True))]
    return dict(positions=len(seen),contracts=receipts,lifted=lifted)


def region(image,name,site,ranges,strict,ordered,*,native_snapshot=False,precise=False):
    """Close the replacement through the first original continuation.
    Every edge is checked, including an ordinary call to the C++ name
    lookup leaf. No transfer is silently cut at a page boundary.
    """
    _,a,b,yes,no = site
    if name=="combine" and strict and not precise:
        # The miss jumps to the SAME merge_append body whose stores
        # and continuations are independently checked under its entry.
        check(no==patch.SITES["merge_append"][1],"unexpected merge site")
        jump = decode(image,no)
        check(jump.mnemonic == "jmp" and jump.operands[0].type == X86_OP_IMM, "merge redirect")
        no = jump.operands[0].imm
        check(any(a <= no < b for a,b in ranges), "merge destination")
    exits = {yes,no}
    visited,outs,writes = set(),set(),[]
    todo = [(a,None)]
    while todo:
        pc,ret = todo.pop()
        if pc in exits:
            check(ret is None,"escape from local leaf")
            outs.add(pc)
            continue
        if (pc,ret) in visited:
            continue
        visited.add((pc,ret))
        i = decode(image,pc)
        nxt = pc+i.size
        check(a<=pc and nxt<=b or any(first<=pc and nxt<=last for first,last in ranges),
              "unexpected replacement exit",name,hex(pc))
        writes.append(effects.store(i,leaf=ret is not None,call_site=name=="rarity" and ret is None))
        if i.mnemonic=="ret":
            check(ret is not None and not i.operands,"unpaired leaf return")
            todo.append((ret,None))
        elif i.mnemonic=="call":
            check(name=="rarity" and ret is None and i.operands[0].type==X86_OP_IMM,
                  "unapproved call",name)
            todo.append((i.operands[0].imm,nxt))
        else:
            if i.mnemonic.startswith("j"):
                check(i.operands[0].type==X86_OP_IMM,"indirect jump",name)
                todo.append((i.operands[0].imm,ret))
            if i.mnemonic!="jmp":
                todo.append((nxt,ret))
    check(outs==exits,"replacement continuations",name)
    count = effects.verify(name,writes,strict=strict,ordered=ordered,native_snapshot=native_snapshot)
    return dict(positions=len(visited),stores=count,exits=list(map(hex,sorted(exits))))


def ordered_copy(image):
    at = patch.SITES["filter"][1]
    entry = decode(image,at)
    check(entry.mnemonic=="jmp" and entry.operands[0].type==X86_OP_IMM,"filter entry")
    pc = expect(image,entry.operands[0].imm,"xor r13d, r13d")
    cmp = decode(image,pc)
    check(cmp.mnemonic=="cmp" and cmp.op_str in ("r12d, 4","r12d, dword ptr [rbp + 0x18]"),
          "unrecognized filter prologue")
    return cmp.op_str!="r12d, 4"


def replacements(stock,image,strict,*,serial=False,precise=False):
    """Classify all interface intervals. Non-overlap of the dynamic
    destinations with live random state is a separate precondition.
    """
    elf = ELFFile(io.BytesIO(image))
    ordered = ordered_copy(image)
    ranges = []
    for section in (".text.sre",".text.aya"):
        sec = elf.get_section_by_name(section)
        if sec:
            a,n = sec["sh_addr"],sec["sh_size"]
            check(sec["sh_offset"]==a and sec["sh_flags"]==6,"replacement mapping")
            mapped(elf,a,a+n,5)
            ranges.append((a,a+n))
    prior = patch.RX_START
    sites = {}
    edits = patch.SITES | patch.SERIAL_SCANS if serial else patch.SITES
    for name,site in sorted(edits.items(),key=lambda item:item[1][1]):
        _,a,b,_,_ = site
        check(prior<=a<b and stock[prior:a]==image[prior:a],"unaccounted text change",hex(prior))
        prior = b
        if stock[a:b]==image[a:b]:
            sites[name] = "stock"
        else:
            sites[name] = region(image,name,site,ranges,strict,ordered,
                                 native_snapshot=sites.get("extract")=="stock",precise=precise)
    check(len(sites)==(55 if serial else 35) and stock[prior:patch.RX_END]==image[prior:patch.RX_END],
          "unaccounted original text")
    return sites


def chance(data):
    """Prove the integer percentage branch for every i31 draw. If
    x=100*q+r with 0<=r<100, the multiplier gives an exact quotient q
    because its excess 28*q plus scaled remainder is strictly < 2^37.
    """
    expect(data,0xBB50F0,"lea rdi, [rip + 0x2cbb231]","mov esi, 0x1ab6","call 0x2f018c0",
           "lea rbx, [rbp - 0x3a0]","mov rdi, rbx","mov esi, eax","call 0x16c38c0",
           "mov rdi, qword ptr [rip + 0x3f12b7f]","mov rsi, qword ptr [rdi + 0x70]",
           "mov rdx, rbx","xor ecx, ecx","xor r8d, r8d","call 0xed2ff0")
    expect(data,0x16B3F1F,"lea rdi, [rip + 0x225b5d6]","mov esi, 0x46f","call 0x2f018c0")
    expect(data,0x2F01915,"lea rdi, [rip + 0x1dc2654]","call 0x3497a90","mov ebp, eax",
           "call 0x2f0c930","mov eax, dword ptr [rip + 0x1dc2642]",
           "lea rcx, [rip + 0x1dc2a0f]","mov dword ptr [rcx], eax")
    check(0x2F0191C+0x1DC2654==0x2F0192E+0x1DC2642==sim.GLOBAL-sim.BASE and
          0x2F01935+0x1DC2A0F==sim.MIRROR-sim.BASE,"global state")
    expect(data,0x28C6F20,"push r15","push r14","push rbx","mov r15, rsi","mov r14, rdi",
           "lea rbx, [rsi + 0x68]","mov rdi, rbx","call 0x348d280","mov rdi, rbx",
           "mov esi, eax","xor edx, edx","call 0x348d190","mov rdi, rbx","call 0x348d1c0",
           "movsxd rbx, eax","imul rax, rbx, 0x51eb851f","mov rcx, rax","shr rcx, 0x3f",
           "sar rax, 0x25","add eax, ecx","imul eax, eax, 0x64","sub ebx, eax",
           "lea rdi, [r14 + 0xb8]","mov rsi, r15","call 0x1264a50","cmp ebx, eax",
           "jge 0x28c6f8a","mov rdi, r14","mov rsi, r15","pop rbx","pop r14","pop r15",
           "jmp 0x163ff10","pop rbx","pop r14","pop r15","ret")
    K = 0x51EB851F
    delta = 100*K-(1<<37)
    high = (0x7fffffff//100)*delta+99*K
    check(0<=delta and high<1<<37 and K*0x7fffffff<1<<63,"percentage division")
    return dict(draw="0x28c6f46",evaluate="0x28c6f71",compare="0x28c6f76",
                excess=delta,bound=high,denominator=1<<37,global_lines=[6838,1135])


def trigger_table(data):
    # v11 and v11s shift the same 256 entries by 64 and 96 bytes.
    # layout.verify independently regenerates every slot.
    for address in (0x3829b00, 0x3829b40, 0x3829b60, 0x3829ba0, 0x3829bc0):
        if digest(data[address:address+1024]) == "7829a100da820a7d8b9678eaf98166428830490c16e33d190d47a59ec58aa926":
            return address
    raise ValueError("unexpected trigger table")


def logical_call(data,name,modified):
    """Check the ordinary call or all instructions of its fast route.
    The next check below establishes membership for each of our four
    node classes, so all guards have a known outcome with profiling off.
    """
    setup = {
        "and_child":("mov rdi, rbx","mov rax, qword ptr [rdi]"),
        "or_head":("mov rax, qword ptr [rdi + 0x78]","mov rdi, qword ptr [rax]",
                   "mov rax, qword ptr [rdi]"),
        "or_next":("mov rax, qword ptr [r12 + 0x78]","mov rdi, qword ptr [rax + rbx*8]",
                   "mov rax, qword ptr [rdi]"),
        "validate":("mov rax, qword ptr [rbx]","mov rdi, rbx")
    }
    _,a,b,yes,no = patch.SITES[name]
    if not modified:
        ordinary = {
            "and_child":("mov rax, qword ptr [rbx]","mov rdi, rbx"),
            "or_head":setup["or_head"][:-1],
            "or_next":setup["or_next"][:-1],
            "validate":setup["validate"]
        }
        check(expect(data,a,*ordinary[name])==b,"original trigger boundary")
        return
    entry = decode(data,a)
    check(entry.mnemonic=="jmp" and entry.operands[0].type==X86_OP_IMM,"logic jump")
    p = expect(data,entry.operands[0].imm,*setup[name])
    def relative(pc,op,dst,target):
        i = decode(data,pc)
        check(i.mnemonic==op and i.op_str.startswith(dst) and
              sum(1 for x in i.operands if x.type==X86_OP_MEM and x.mem.base==X86_REG_RIP and
                  not x.mem.index and not x.mem.segment and pc+i.size+x.mem.disp==target)==1,
              "logical guard",hex(pc))
        return pc+i.size
    if name=="validate":
        p = expect(data,p,"test r15, r15")
    else:
        check(decode(data,p).op_str.endswith("], 0"),"profiling must be off")
        p = relative(p,"cmp","byte ptr [rip",0x551B2C0)
    p = expect(data,p,f"jne {no:#x}")
    p = relative(p,"lea","rcx, [rip",0x44E9A10)
    p = expect(data,p,"mov rdx, rax","sub rdx, rcx","cmp rdx, 0x2dc528",f"ja {no:#x}",
               "imul r8d, edx, 0xf75df30d","shr r8d, 0x18")
    p = relative(p,"lea","rcx, [rip",trigger_table(data))
    p = expect(data,p,"cmp dword ptr [rcx + r8*4], edx",f"jne {no:#x}")
    if name!="validate":
        p = expect(data,p,"add rax, 0x10")
    if name=="and_child":
        p = expect(data,p,"mov rsi, r15")
    expect(data,p,f"jmp {yes:#x}")


def logic(data,g,modified):
    """Finite stable AND / OR / constant trees on the ordinary path.

    Invariant at either loop head: the first k children were visited
    once in order and all returned the neutral value. CALLEE-saved
    registers keep the loop bound, index, parent and scope. A child
    result is observed through AL only, so different caller-save
    garbage cannot affect the stop or continuation decision.
    """
    for name in sim.STAGES.values():
        logical_call(data,name,modified)
    classes = {}
    for name,vt,body,getter in (
            ("root",sim.ROOT,0x124AE10,0xA75560),("and",sim.AND,0x124AE10,0xA75560),
            ("or",sim.OR,0x2D753C0,0x2D809A0),("constant",sim.ALWAYS,0x2D83EC0,0x2D841D0)):
        for offset,fn in ((0x10,0x1248F30),(0x20,body),(0x78,getter),(0xC0,0x1249A50)):
            check(g.get(sim.BASE+vt+offset)==sim.BASE+fn,"logical vtable",name,hex(offset))
        expect(data,getter,"xor eax, eax","ret")
        delta = vt-0x44E9A10
        slot = ((delta*0xf75df30d)&sim.MASK)>>24
        if modified:
            check(0<=delta<=0x2dc528 and
                  g.get(sim.BASE+trigger_table(data)+4*slot,4)==delta,"logical class membership")
        classes[name] = dict(vtable=hex(vt),body=hex(body),getter=hex(getter),slot=slot)

    # Only the branch for a zero mask. Validation returns true without
    # testing the scope object or consulting TLS, logging or a callback.
    expect(data,0x1249A50,"push rbp","push r15","push r14","push r12","push rbx",
           "sub rsp, 0x70","mov r14, rsi","mov rbx, rdi","mov rax, qword ptr [rdi]",
           "call qword ptr [rax + 0x78]","mov r15, rax","mov rdi, r14","mov rsi, rax",
           "call 0x1038ee0","mov bpl, 1","test al, al","jne 0x1249b8d")
    expect(data,0x1038EE0,"push rbx","mov bl, 1","test rsi, rsi","je 0x1038efa")
    expect(data,0x1038EFA,"mov eax, ebx","pop rbx","ret")
    expect(data,0x1249B8D,"mov eax, ebp","add rsp, 0x70","pop rbx","pop r12","pop r14",
           "pop r15","pop rbp","ret")
    expect(data,0x1248F30,"push r15","push r14","push r12","push rbx","push rax",
           "mov r14, rsi","mov rbx, rdi","mov qword ptr [rsp], 0","lea rax, [rip + 0x42d2373]",
           "cmp byte ptr [rax], 0","je 0x1248f7f")
    check(0x1248F4D+0x42D2373==0x551B2C0 and
          expect(data,0x1248F7F,"xor r15d, r15d")==0x1248F82,"profile guard")
    expect(data,0x1248F88,"mov rsi, r14","call qword ptr [rax + 0xc0]","test al, al",
           "je 0x1248faa","mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14",
           "call qword ptr [rax + 0x20]","mov ebx, eax","test r15, r15","jne 0x1248fb1",
           "jmp 0x1248fc1")
    expect(data,0x1248FC1,"mov eax, ebx","add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")
    expect(data,0x2D83EC0,"mov al, byte ptr [rdi + 0x210]","ret")

    # AND. A true result increments the index or returns true at n.
    expect(data,0x124AE10,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x18","mov r12d, dword ptr [rdi + 0x84]","mov al, 1","test r12d, r12d",
           "jle 0x124af38","mov r15, rsi","mov rbp, rdi","lea rax, [rdi + 0x10]",
           "mov qword ptr [rsp + 0x10], rax","xor r14d, r14d","mov qword ptr [rsp + 8], r12",
           "jmp 0x124ae6e")
    expect(data,0x124AE61,"add r14, 1","cmp r12, r14","je 0x124af36",
           "mov rax, qword ptr [rbp + 0x78]","mov rbx, qword ptr [rax + r14*8]",
           "movzx ecx, byte ptr [rbp + 8]","mov rax, qword ptr [rbp + 0x28]",
           "test cl, cl","jne 0x124aea0","test rax, rax","jne 0x124aea0")
    expect(data,0x124AE8D,"mov rsi, r15","call qword ptr [rax + 0x10]","test al, al",
           "jne 0x124ae61","jmp 0x124af32")
    expect(data,0x124AF32,"xor eax, eax","jmp 0x124af38","mov al, 1","add rsp, 0x18",
           "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    # OR. Head is separate. After the head, k==n returns false. If a
    # child succeeds then k<n, exactly the unsigned SETB condition.
    expect(data,0x2D753C0,"push r15","push r14","push r12","push rbx","push rax",
           "mov r15d, dword ptr [rdi + 0x84]","test r15d, r15d","jle 0x2d7542a",
           "mov r14, rsi","mov r12, rdi")
    expect(data,0x2D753E1,"mov rax, qword ptr [rdi]","call qword ptr [rax + 0x10]",
           "mov ecx, eax","mov al, 1","test cl, cl","jne 0x2d7542c","mov ecx, 1",
           "nop word ptr cs:[rax + rax]","nop","mov rbx, rcx","cmp r15, rcx","je 0x2d75422")
    expect(data,0x2D75411,"mov rax, qword ptr [rdi]","mov rsi, r14",
           "call qword ptr [rax + 0x10]","lea rcx, [rbx + 1]","test al, al","je 0x2d75400",
           "cmp rbx, r15","setb al","jmp 0x2d7542c","xor eax, eax","add rsp, 8","pop rbx",
           "pop r12","pop r14","pop r15","ret")
    return dict(classes=classes,empty_and=True,empty_or=False,
                assumptions=["finite tree, valid stable vectors and boolean leaves",
                             "AND +8 and +0x28 zero, profile off, private adequate stack",
                             "ordinary returns, only AL observed"])


def exercise_core(g):
    p = g.alloc(16)
    for row in oracle.DRAWS:
        n,a,b,c,d = row[:5]
        g.write(p,sim.pack(b,c) if n<=5 else sim.pack(a,b))
        args = [p]
        if n<=3:
            args.append(a)
        if 11<=n<=14:
            mask = (1<<(32 if n<=12 else 64))-1
            args.extend((c&mask,d&mask))
        if n in (16,17):
            g.write(p+8,sim.pack(c,d))
            args.append(p+8)
        result = g.call(ENTRIES[n],*args)
        if n==10:
            result = g.uc.reg_read(X.UC_X86_REG_XMM0)&sim.MASK
        elif n==16:
            result &= 255
        elif n in (2,17):
            result = 0
        check((result,*g.state(p))==row[5:],"prior RNG oracle",NAMES[n],result,g.state(p))
    check(not g.imports,"RNG called an imported routine")

    # Equal bounds still consume words. A zero divisor is outside the
    # ordinary range API. Record the synchronous exception and the state
    # visible there, without continuing through a user signal handler.
    edges = {}
    interrupts = []

    def interrupt(u,number,user):
        ip = u.reg_read(X.UC_X86_REG_RIP)-sim.BASE
        interrupts.append((number,ip,g.state(p)))
        u.reg_write(X.UC_X86_REG_RIP,sim.STOP)
        u.emu_stop()

    handle = g.uc.hook_add(U.UC_HOOK_INTR,interrupt)
    for n in (11,12,13,14,18,19):
        step = STEPS[n]
        start = sim.MASK,0x31415926
        expected = step-1,start[1]
        g.write(p,sim.pack(*start))
        check(g.call(ENTRIES[n],p,17,17)==17 and g.state(p)==expected,
              "equal bound",NAMES[n])
        bits = 32*step
        lo = 1<<(bits-1) if n in (12,14,19) else 0
        hi = (lo-1)&((1<<bits)-1)
        g.write(p,sim.pack(*start))
        interrupts.clear()
        g.call(ENTRIES[n],p,lo,hi)
        check(len(interrupts)==1,"expected one CPU fault",NAMES[n])
        number,ip,state = interrupts[0]
        check(number==0 and state==expected,"unexpected fault or draw order",NAMES[n],interrupts)
        edges[NAMES[n]]=dict(singleton_result=17,zero_span_fault=hex(ip),
                              before=start[0],visible_counter=state[0],stream=state[1])
    g.uc.hook_del(handle)
    return edges


def check_event(vector,result,log):
    seed,choice,selected,after,mirror,local,following,n,*sequence = result
    check(n==len(sequence),"event trace length")
    def rows(kind):
        return [item[1:] for item in log if item[0]==kind]
    events = [num for num in sequence if num not in (6838,1135)]
    sites = [num for num in sequence if num in (6838,1135)]
    check(sites==([6838] if choice<0 else [6838,1135]),"global call order")
    check(rows("return")==[(num,x,(vector[0]+i+1)&sim.MASK)
                           for i,(num,x) in enumerate(zip(sites,(seed,choice)))],"draw mismatch")
    check(rows("global")==[((vector[0]+i)&sim.MASK,vector[1],x)
                          for i,x in enumerate((seed,choice)) if x>=0],"global state sequence")
    expected_writes = []
    for i in range(len(sites)):
        value = (vector[0]+i+1)&sim.MASK
        expected_writes.extend([("0x3497aca","0x4cc3f70",4,value),
                                ("0x2f01935","0x4cc4344",4,value)])
    check(rows("write")==expected_writes,"global/mirror write order",rows("write"))
    check(rows("seed")==[(x,0x5ea6ba9f,sim.word(x,0x5ea6ba9f)) for x in (1,seed)],
          "temporary draws for construction and seeding")
    first = sim.word(seed,0x5ea6ba9f)
    words = [((first+i)&sim.MASK,0) for i in range(len(events))]
    check(rows("scope")==[(*state,sim.word(*state)&0x7fffffff) for state in words] and
          local==(first+len(events))&sim.MASK,"effect state sequence")
    decisions = rows("compare")
    check([ident for ident,*_ in decisions]==events,"one comparison per effect")
    for index,(ident,roll,threshold,taken) in enumerate(decisions):
        check(roll==(sim.word(*words[index])&0x7fffffff)%100,"roll to comparison")
        if ident<10:
            entered = index+1<len(events) and events[index+1]==ident+10
            check(entered==bool(taken),"strict chance branch",ident,roll,threshold)
        else:
            check(not taken and threshold==0,"unexpected grandchild")
    return dict(global_calls=sites,selected=selected,counter=after,mirror=mirror,next_i31=following,
                scope_counter=local,effects=events,rolls=[r for _,r,*_ in decisions])


def event_cases():
    for i,row in enumerate(oracle.EVENTS):
        yield "recorded_"+str(i),row[:14],row[14:]
    # Vary exactly one field at a time from equality. Crossing this
    # threshold shifts subsequent scope draws. Failing the predicate
    # instead suppresses a *global* draw and its mirror store.
    equal = oracle.EVENTS[1][:11]+(17,0,0)
    yield "equal",equal,None
    yield "above",equal[:11]+(18,0,0),None
    yield "blocked",equal[:3]+(1,)+equal[4:],None


def execute(g):
    # Run range exceptions in a separate guest. The event fixture
    # initializes C++ objects and has a deliberately richer ABI model.
    logs,summaries,visits = {},{},{}
    for name,vector,prior in event_cases():
        result,log,hits = g.event_run(vector)
        if prior is not None:
            check(result==prior,"prior event oracle",name,result,prior)
        logs[name] = log
        visits[name] = hits
        summaries[name] = check_event(vector,result,log)
    a,b,c = [summaries[name] for name in ("equal","above","blocked")]
    check(a["effects"]==[1,2,6] and b["effects"]==[1,11,2,6] and c["effects"]==[1,6],
          "intervention did not reach its expected branch")
    check(a["rolls"]==[17,3,51] and b["rolls"]==[17,3,51,69] and
          b["scope_counter"]==a["scope_counter"]+1 and a["next_i31"]==b["next_i31"],
          "effect did not advance exactly one scope draw")
    check(c["selected"]==-1 and c["next_i31"]==oracle.EVENTS[1][15] and
          c["counter"]+1==a["counter"],"trigger did not suppress one global draw")
    def predicates(key):
        return [row[1] for row in logs[key] if row[0]=="predicate"]
    prefix = ["trigger0","or0","first0","second0"]
    # When no option works, the real caller tries the predicate twice.
    check(predicates("equal")==prefix+["tail0","allow0"] and
          predicates("blocked")==2*(prefix+["last0"]),"short-circuit path",predicates("blocked"))
    for name in ("equal","blocked"):
        summaries[name]["predicates"] = predicates(name)
    return (logs,summaries,dict(g.imports)),visits["equal"]


def verify(stock,v9,candidate):
    from patcher import RESEARCH, SERIAL_BUILDS, PRECISE_BUILDS
    serial = {RESEARCH[v] for v in SERIAL_BUILDS}
    precise = {RESEARCH[v] for v in PRECISE_BUILDS}
    images = dict(stock=stock,v9=v9,candidate=candidate)
    sha = {k:digest(v) for k,v in images.items()}
    check(sha["stock"]==patch.SHA and sha["v9"]==V9,"wrong stock or baseline")
    rng = core(stock,stock)
    comparison = chance(stock)
    coverage,visits = {},{}
    for key,image in images.items():
        if key!="stock":
            check(core(stock,image)==rng and chance(image)==comparison,"changed RNG interface")
            coverage[key] = replacements(stock,image,key=="candidate",serial=sha[key] in serial,
                                         precise=sha[key] in precise)
        with sim.Guest(image) as g:
            logical = logic(image,g,key!="stock")
            boundary = exercise_core(g)
        with sim.Events(image) as g:
            common,visits[key] = execute(g)
        if key=="stock":
            original_ranges,original_events,original_logic = boundary,common,logical
        else:
            check(logical==original_logic,"logical classes changed",key)
            check(boundary==original_ranges,"range exception mismatch",key)
            check(common==original_events,"event sequence mismatch",key)
    check(visits["v9"]==visits["candidate"] and
          set(visits["stock"])==set(sim.STAGES.values()) and
          visits["stock"]["validate"]==6 and visits["candidate"]["validate"]==2,
          "fixture failed to distinguish the fast path")
    logs,summaries,imports = original_events
    return dict(sha256=sha,core=rng,percentage=comparison,replacements=coverage,logic=original_logic,
                ordered_copy=ordered_copy(candidate),
                prior_abi_rows=len(oracle.DRAWS),prior_event_rows=len(oracle.EVENTS),
                ranges=original_ranges,events=summaries,imports=imports,one_option_visits=visits,
                equal_case_execution=[list(event) for event in logs["equal"]],
                conditions=["matching initial state and machine environment",
                            "ordered access to each stream, no unmodeled aliases or observers",
                            "same continuation state, callbacks and predicate results at changed sites",
                            "synthetic event tree, profiling off, successful modeled imports"])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("output",nargs="?",default="random-contract.json")
    p.add_argument("--stock",type=Path,default=patch.ORIGINAL)
    p.add_argument("--v9",type=Path,default=patch.OUT/"candidates/v9/stellaris")
    p.add_argument("--candidate",type=Path,default=patch.OUT/"candidates/v10ordered/stellaris")
    args = p.parse_args()
    check(Path(args.output).name==args.output and args.output.endswith(".json"),"report name")
    result = verify(args.stock.read_bytes(),args.v9.read_bytes(),args.candidate.read_bytes())
    report = patch.OUT/args.output
    report.write_text(json.dumps(result,indent=2)+"\n")
    print(report,result["sha256"]["candidate"])


if __name__=="__main__":
    main()
