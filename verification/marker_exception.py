"""Synchronous C++ propagation through the two modifier marking paths.

Read the active FDE and LSDA at each real return PC minus one. Check
the name slot from its two initializers through link insertion, unwind
and possible termination. Follow two distinct outer cleanup shapes.
No conclusion about fault recovery, asynchronous signals or observers
of a concurrently changed definition is derived from this proof.
"""
import argparse
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone.x86_const import X86_OP_IMM, X86_REG_RSP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if __package__:
    from . import retain_flow as link
    from . import append_alias
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import retain_flow as link
    import append_alias


abi,unwind,dis,take,check = link.abi,link.unwind,link.dis,link.take,link.check
MERGE,SCALE,INSERT = 0xA37C90,0xA37FC0,0xA2B560
LOAD,WORKER,POOL = 0x1C74320,0x14C75B0,0xA28590
KEYS,ROWS = 0xA2B210,0xA381C0
END = {MERGE:0xA37FBE,SCALE:0xA381B7,INSERT:0xA2B845,KEYS:0xA2B3A9,ROWS:0xA383A6,
       LOAD:0x1C755B0,WORKER:0x14C7C54,POOL:0xA285F2}
PATCH = {0xA37D20:(0x5910C60,0x5910CB7,MERGE,{0xA37D25,0xA37D51}),
         0xA37DD0:(0x5910180,0x5910274,MERGE,{0xA37DE3,0xA37D20}),
         0xA37D66:(0x5910F00,0x5910F21,MERGE,{0xA37D71}),
         0xA38010:(0x5910280,0x59102F4,SCALE,{0xA38022,0xA38109}),
         0xA380F9:(0x5910F40,0x5910F61,SCALE,{0xA38104})}
ORDERED_PATCH = {
    0xA37D20:(0x5910C60,0x5910CBE,MERGE,{0xA37D25,0xA37D51}),
    0xA37DD0:(0x5910180,0x5910274,MERGE,{0xA37DE3,0x5910C60}),
    0xA38010:PATCH[0xA38010],
}
PASS = (None,0)
# Empty lists in the LSDA have different semantics from an explicit
# zero landing pad. Only synchronous, ordinary throw sites are projected.
PADS = {
    0xA37CB8:PASS,0xA37D2D:PASS,0xA37D4C:PASS,0xA37E30:PASS,0xA37E7D:PASS,
    0xA37EA1:(0xA37F95,0),0xA37ED1:(0xA37F95,0),0xA37EEA:(0xA37F71,1),
    0xA37F16:(0xA37F79,0),0xA37F46:(0xA37F79,0),0xA37F58:(0xA37F69,1),
    0xA37F89:(0xA37F8D,1),0xA37FAC:(0xA37FB6,1),0xA37FB1:PASS,0xA37FB9:PASS}
PARENTS = {LOAD:{0x1C7485E:0x1C75599,0x1C74954:0x1C7559B,0x1C755A3:None,0x1C755AB:None},
           WORKER:{0x14C76AF:0x14C7BCE,0x14C7BD5:None,0x14C7C47:None,0x14C7C4F:None}}


def line(image,pc,end,*ops):
    check(take(image,pc,*ops)==end,"instruction boundary",hex(pc))


class Index:
    """Inspect the loader-selected table, including the added .eh_frame.sre."""
    def __init__(self,image):
        self.image = image
        elf = self.elf = ELFFile(io.BytesIO(image))
        link.bindings(image,elf)
        active, = [s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_EH_FRAME"]
        header = elf.get_section_by_name(".eh_frame_hdr")
        check(active["p_vaddr"]==header["sh_addr"] and active.data()==header.data(),"active index")
        self.table = unwind.index(elf)
        check(all(a[0]<b[0] for a,b in zip(self.table,self.table[1:])),"ambiguous unwind index")
        self.base,self.info = unwind._info(elf)
        extra = elf.get_section_by_name(".eh_frame.sre")
        if extra is not None:
            self.high = extra["sh_addr"]
            self.extra = CallFrameInfo(io.BytesIO(extra.data()),extra.data_size,self.high,
                                       elf.get_dwarf_info().structs,for_eh_frame=True)

    def frame(self,root,end,extra=False):
        pos = bisect.bisect_left(self.table,(root,))
        owner,address = self.table[pos]
        check(owner==root and (pos+1==len(self.table) or self.table[pos+1][0]>=end),
              "overlapping FDE",hex(root))
        base,info = (self.high,self.extra) if extra else (self.base,self.info)
        check(0<=address-base<info.size,"FDE section")
        frame = info._parse_entry_at(address-base)
        check(frame["initial_location"]==root and frame["address_range"]==end-root,
              "FDE extent",hex(root))
        if root in (MERGE,INSERT):
            link.personality(self.image,base,frame)
        elif root in PARENTS:
            check(frame.lsda_pointer,"missing caller LSDA")
            abi.check_personality(self.image,base,frame)
        else:
            check(frame.lsda_pointer is None and frame.cie["augmentation"]==b"zR" and
                  frame.cie["return_address_register"]==16,"unexpected handler",hex(root))
        return frame


def recovery(frame,pc,layout,reg=7):
    row = next(r for r in reversed(frame.get_decoded().table) if r["pc"]<=pc)
    cfa = row["cfa"]
    rules = {r:v for r,v in row.items() if isinstance(r,int)}
    check((cfa.reg,cfa.offset)==(reg,layout[0]) and set(rules)==set(layout[1]) and
          all(v.type=="OFFSET" and v.arg==layout[1][r] for r,v in rules.items()),
          "exceptional register recovery",hex(pc))


def inners(index):
    """The unit and scaled marker use different call frames.

    Besides local cleanup, check both insertion layers: key or value
    growth propagates straight through; link growth can unwind into the
    owner of a temporary name. A missing call range is never accepted
    as an explicit propagation route.
    """
    image = index.image
    layouts = {}
    actual = {}
    for root in (MERGE,SCALE,KEYS,ROWS,INSERT,POOL):
        f = index.frame(root,END[root])
        layout = layouts[root] = abi.prologue(image,root)
        entries = link.actions(image,f.lsda_pointer,END[root]-root) if root in (MERGE,INSERT) else []
        for i in dis.disasm(image[root:END[root]],root):
            if i.mnemonic!="call":
                continue
            pc = i.address
            inside = pc+i.size-1
            recovery(f,inside,layout)
            if root in (MERGE,INSERT):
                matches = [(root+p if p else None,a) for lo,hi,p,a in entries if lo<=inside-root<hi]
                if root==MERGE:
                    expected = [] if pc in (0xA37F6C,0xA37F74,0xA37F90) else [PADS[pc]]
                else:
                    expected = [] if pc in link.UNCOVERED else [link.PADS.get(pc,PASS)]
                check(matches==expected,"wrong landing action",hex(pc))
                if not matches:
                    continue
                pad,action = matches[0]
            else:
                pad,action = PASS
            if pad:
                recovery(f,pad,layout)
            actual[hex(pc)] = [hex(pad) if pad else None,action]
        check(i.address+i.size==END[root],"truncated frame",hex(root))
    check(all(hex(pc) in actual for pc in (*PADS,0xA2B5B6,0xA2B802,0xA3802B,0xA380E2,
                                            0xA2B25A,0xA3820D,0xA285DD)),"missing call")
    return layouts,actual


def detours(index,layouts,*,strict=False):
    """A branch never creates a synthetic throwing frame. Every exit
    rejoins the owner with its original CFI before another call."""
    data = index.image
    states = {}
    for source,(start,end,owner,exits) in (ORDERED_PATCH if strict else PATCH).items():
        take(data,source,f"jmp {start:#x}")
        f = index.frame(start,end,True)
        caller = index.frame(owner,END[owner])
        recovery(caller,source,layouts[owner])
        code = {i.address:i for i in dis.disasm(data[start:end],start)}
        work,seen,taken = [start],set(),set()
        while work:
            pc = work.pop()
            if pc in exits:
                if pc == 0x5910C60:
                    # Direct miss into the insertion FDE, still in MERGE's frame.
                    check(strict and owner == MERGE, "unexpected insertion edge")
                    recovery(index.frame(pc,0x5910CBE,True),pc,layouts[owner])
                else:
                    recovery(caller,pc,layouts[owner])
                taken.add(pc)
                continue
            if pc in seen:
                continue
            check(pc in code,"thunk exit",hex(pc))
            seen.add(pc)
            recovery(f,pc,layouts[owner])
            i = code[pc]
            check(i.mnemonic not in ("call","ret","ud2","int3","syscall") and
                  X86_REG_RSP not in i.regs_access()[1],"thunk changed frame",hex(pc))
            if i.mnemonic.startswith("j"):
                check(i.operands[0].type==X86_OP_IMM,"unknown thunk branch")
                work.append(i.operands[0].imm)
            if i.mnemonic!="jmp":
                work.append(pc+i.size)
        check(taken==exits,"missing rejoin edge")
        states[hex(source)] = dict(entry=hex(start),positions=len(seen),
                                   exits=list(map(hex,sorted(taken))),cfa=layouts[owner][0])
    for pc,ret in (() if strict else ((0x5910F00,0xA37D71),(0x5910F40,0xA38104))):
        target = "dword ptr [rax + rcx + 0xa8], 0x20000000"
        take(data,pc,"test "+target,f"jne {ret:#x}","or "+target,f"jmp {ret:#x}")
    # On either full array both guards transfer before any store or
    # loss of ESI/RDI, restoring the original two potentially throwing calls.
    take(data,0x5910C60,"mov rdi, qword ptr [rsp + 0x50]","cmp esi, dword ptr [r12 + 0x18]",
         "jae 0xa37d25","mov edx, dword ptr [r12 + 0x44]","cmp edx, dword ptr [r12 + 0x40]",
         "jae 0xa37d25")
    return states


def no_side_entry(data,root,start,end):
    for i in dis.disasm(data[root:END[root]],root):
        if not i.mnemonic.startswith("j"):
            continue
        check(i.operands[0].type==X86_OP_IMM,"computed jump",hex(i.address))
        if not start<=i.address<end:
            check(not start<i.operands[0].imm<end,"side entry",hex(i.address))


def slot(data):
    """Merge +0x18 was a *key* during unit appends. It is not a name
    until a real clone returns or the sentinel has been stored. Neither
    a failed clone nor failed scalar growth enters name cleanup.
    """
    no_side_entry(data,MERGE,0xA37E41,0xA37F5A)
    take(data,MERGE,*link.SPILLS,"sub rsp, 0x58","mov r13d, r9d","mov ebp, r8d",
         "mov qword ptr [rsp + 0x30], rcx","mov r14, rdx","mov rbx, rsi","mov r12, rdi",
         "mov rax, qword ptr [rsi]","mov rdi, rsi","call qword ptr [rax + 0x48]",
         "test al, al","jne 0xa37f5a","movsxd r15, dword ptr [rbx + 0x44]",
         "test r15, r15","je 0xa37f5a","mov qword ptr [rsp + 0x40], r14",
         "and ebp, dword ptr [r12 + 0xac]","mov qword ptr [rsp + 0x38], rbx")
    take(data,0xA37D71,"add r14, 0x10","cmp r14, r15","je 0xa37e41")
    take(data,0xA37E25,"mov rdi, r12","mov rsi, r14","mov rdx, qword ptr [rsp + 0x30]",
         "call 0xa37fc0","mov r8b, 1","mov rax, qword ptr [rip + 0x3d8f6f9]","jmp 0xa37e00")
    take(data,0xA38104,"jmp 0xa381ad")
    take(data,0xA381AD,"add rsp, 0x10","pop rbx","pop r14","pop r15","ret")
    # Both saved key/amount slots are overwritten before any call
    # protected by a nonzero landing pad. +0x90 is argument seven.
    setup = ("mov rax, qword ptr [rsp + 0x30]","mov qword ptr [rsp + 0x28], rax",
             "mov dword ptr [rsp + 0x24], ebp")
    insert = ("call qword ptr [rax + 0x58]","mov esi, dword ptr [r12 + 0x9c]","add r12, 0x88",
              "lea rcx, [rsp + 0x17]","mov qword ptr [rsp], rcx","lea rcx, [rsp + 0x28]",
              "lea r8, [rsp + 0x24]","lea r9, [rsp + 0x18]","mov rdi, r12","mov rdx, rax",
              "call 0xa2b560","mov rdi, qword ptr [rsp + 0x18]")
    line(data,0xA37E41,0xA37F69,"cmp dword ptr [r12 + 0xa8], 0","mov r14, qword ptr [rsp + 0x40]",
         "mov rbx, qword ptr [rsp + 0x38]","jle 0xa37f5a","and r8b, 1","je 0xa37f5a","not r13d",
         "mov rax, qword ptr [rsp + 0x90]","and ebp, r13d","test rax, rax","je 0xa37eee",
         "mov rdi, qword ptr [rax]","mov rax, qword ptr [rdi]","call qword ptr [rax + 8]",
         "mov qword ptr [rsp + 0x18], rax",*setup,"mov byte ptr [rsp + 0x17], 1",
         "mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14",*insert,
         f"lea rax, [rip + {link.EMPTY-0xA37EE2:#x}]","cmp rdi, rax","je 0xa37f5a",
         "mov rax, qword ptr [rdi]","call qword ptr [rax]","jmp 0xa37f5a","mov rsi, r14",
         f"lea r14, [rip + {link.EMPTY-0xA37EF8:#x}]","mov qword ptr [rsp + 0x18], r14",
         *setup,"mov byte ptr [rsp + 0x17], 0","mov rax, qword ptr [rbx]","mov rdi, rbx",
         *insert,"cmp rdi, r14","je 0xa37f5a","mov rax, qword ptr [rdi]","call qword ptr [rax]",
         "add rsp, 0x58",*link.RESTORE)
    # The endpoint of the insertion on both paths is length n. The
    # existing transfer proof compares the actual operations that move
    # the pointer and replace the source by EMPTY on both growth paths.
    # In particular, the allocation call precedes that store, whereas
    # release of the old buffer (0xa2b802) follows it.
    link.insert(data)
    # RBX is callee-saved through virtual cleanup. R14 on the default
    # path is restored by unwinding the throwing callee. The selector
    # and flags are never inputs to the release decision.
    terminate = ("mov rdi, rax","call 0x973af0")
    release = ("mov rax, qword ptr [rdi]","call qword ptr [rax]")
    line(data,0xA37F69,END[MERGE],*terminate,*terminate,"mov rbx, rax",
         "mov rdi, qword ptr [rsp + 0x18]","cmp rdi, r14","je 0xa37fae",*release,
         "jmp 0xa37fae",*terminate,"mov rbx, rax","mov rdi, qword ptr [rsp + 0x18]",
         f"lea rax, [rip + {link.EMPTY-0xA37FA4:#x}]","cmp rdi, rax","je 0xa37fae",*release,
         "mov rdi, rbx","call 0x801890",*terminate)
    take(data,0x973AF0,"push rax","call 0x8020d0","call 0x8028a0")


def pool(data):
    """The callee may have changed the caller's pool before throwing.
    With a non-null destination, splice the chain and bypass release.
    Otherwise read the next pointer before invoking the release method.
    For a finite chain preserved by each release, its length decreases
    by one on every back edge. An empty chain performs no release.
    """
    line(data,POOL,END[POOL],"push rbx","mov rbx, rdi","mov rax, qword ptr [rdi + 0x10]",
         "test rax, rax","je 0xa285e0","mov rcx, qword ptr [rax + 8]","lea rdx, [rcx + 0xb8]",
         "test rcx, rcx","cmove rdx, rax","mov rcx, qword ptr [rbx]","mov qword ptr [rdx], rcx",
         "mov rcx, qword ptr [rbx + 8]","test rcx, rcx","je 0xa285c2","mov qword ptr [rax + 8], rcx",
         "mov qword ptr [rbx], 0","jmp 0xa285e8","nop dword ptr [rax + rax]",
         "mov rax, qword ptr [rdi + 0xb8]","mov qword ptr [rbx], rax","mov rax, qword ptr [rdi]",
         "call qword ptr [rax + 8]","mov rdi, qword ptr [rbx]","test rdi, rdi","jne 0xa285d0",
         "mov qword ptr [rbx + 8], 0","pop rbx","ret")


def caller_code(data):
    """At all three call sites the seventh argument is null. Thus the
    name slot is EMPTY across a retain failure even if a key was spilled
    there earlier. A nondefault clone needs another caller.
    """
    no_side_entry(data,WORKER,WORKER,0x14C76B4)
    no_side_entry(data,LOAD,0x1C7481F,0x1C74863)
    no_side_entry(data,LOAD,0x1C74914,0x1C74959)
    take(data,LOAD,*link.SPILLS,"sub rsp, 0x578")
    zero = ("xorps xmm0, xmm0","movaps xmmword ptr [rsp + 0x60], xmm0",
            "mov qword ptr [rsp + 0x70], 0","mov qword ptr [rsp], 0")
    invoke = ("mov r8d, 0xffffffff","xor r9d, r9d","call 0xa37c90")
    line(data,0x1C7481F,0x1C74863,"lea rdi, [rbx + 0x3b0]","lea rsi, [r14 + 0x838]",
         *zero,"lea rdx, [rsp + 0x60]","mov ecx, 0x186a0","mov qword ptr [rsp + 0x40], rdi",
         *invoke)
    line(data,0x1C74914,0x1C74959,"mov rax, qword ptr [rbx]","mov rsi, qword ptr [rax + 0x40]",
         "mov eax, 0x400","add rsi, rax",*zero,"mov ecx, 0x186a0","mov rdi, qword ptr [rsp + 0x40]",
         "lea rdx, [rsp + 0x60]",*invoke)
    line(data,0x1C75599,END[LOAD],"jmp 0x1c7559b","mov rbx, rax","lea rdi, [rsp + 0x60]",
         "call 0xa28590","mov rdi, rbx","call 0x801890")
    # [rbp-0x180,rbp-0xc8) holds the destination; the three pool
    # words [rbp-0x80,rbp-0x68) are outside that live object.
    line(data,WORKER,0x14C76B4,"push rbp","mov rbp, rsp",*link.SPILLS[1:],"sub rsp, 0x158",
         "mov r15, rsi","mov qword ptr [rbp - 0x168], 4","lea rax, [rip + 0x3029d5f]",
         "mov qword ptr [rbp - 0x178], rax","lea rax, [rbp - 0x160]","mov qword ptr [rbp - 0x170], rax",
         "mov qword ptr [rbp - 0x140], 4","lea rax, [rip + 0x3029d88]",
         "mov qword ptr [rbp - 0x150], rax","lea rax, [rbp - 0x138]","mov qword ptr [rbp - 0x148], rax",
         "lea rax, [rip + 0x3029e04]","mov qword ptr [rbp - 0xf8], rax","xorps xmm0, xmm0",
         "movups xmmword ptr [rbp - 0xf0], xmm0","lea rax, [rip + 0x32fffbc]",
         "mov qword ptr [rbp - 0xe0], rax","movabs rax, 0xffffffff00000001",
         "mov qword ptr [rbp - 0xd8], rax","mov byte ptr [rbp - 0xd0], 1",
         "lea rax, [rip + 0x307af86]","add rax, 0x10","mov qword ptr [rbp - 0x180], rax",
         "mov rax, qword ptr [rip + 0x35fd8bc]","mov rsi, qword ptr [rax + 0x78]",
         "mov qword ptr [rbp - 0xb8], rdi","movsxd rax, dword ptr [rdi + 0x3410]",
         "imul rcx, rax, 0x186a0","movaps xmmword ptr [rbp - 0x80], xmm0",
         "mov qword ptr [rbp - 0x70], 0","add rsi, 0x78","sub rsp, 8",
         "lea rdi, [rbp - 0x180]","lea rdx, [rbp - 0x80]","mov r8d, 0xffffffff",
         "xor r9d, r9d","push 0","call 0xa37c90")
    take(data,0x14C7BCE,"mov rbx, rax","lea rdi, [rbp - 0x80]","call 0xa28590","jmp 0x14c7c40")
    line(data,0x14C7C40,END[WORKER],"lea rdi, [rbp - 0x180]","call 0xea1bc0",
         "mov rdi, rbx","call 0x801890")
    pool(data)


def parents(index):
    data = index.image
    caller_code(data)
    places = {}
    for root,expected in PARENTS.items():
        f = index.frame(root,END[root])
        if root==LOAD:
            reg,layout = 7,abi.prologue(data,root)
        else:
            # DW_CFA_def_cfa_register RBP keeps CFA stable across the
            # outgoing stack adjustment. Check the GNU argument size at
            # the actual return PC; pyelftools' decoded row omits it.
            reg,layout = 6,(16,abi.prologue(data,MERGE)[1])
            pc = root
            changes = []
            check(f.cie["code_alignment_factor"]==1,"code alignment")
            for rule in f.instructions:
                if rule.opcode in (2,3,4) or rule.opcode & 0xc0==0x40:
                    pc += rule.args[0]
                elif rule.opcode==0x2e:
                    changes.append((pc,rule.args[0]))
            check(changes[:2]==[(0x14C7695,16),(0x14C76FE,0)],"worker argument area")
        for pc,pad in expected.items():
            i = abi.decode(dis,data,pc)
            check(i.mnemonic=="call","lost caller",hex(pc))
            point = pc+i.size-1
            check(abi.flow.landing(data,f,point)==pad,"caller landing",hex(pc))
            recovery(f,point,layout,reg)
            if pad:
                recovery(f,pad,layout,reg)
                places[hex(pc)] = hex(pad)
    return places


def verify(stock,product,*,strict=False):
    before,after = Index(stock),Index(product)
    for root,end in END.items():
        original = bytearray(stock[root:end])
        for pc,(_,_,owner,_) in (ORDERED_PATCH if strict else PATCH).items():
            if root==owner:
                n = {0xA37D66:11,0xA380F9:11,0xA38010:9}.get(pc,5)
                original[pc-root:pc-root+n] = product[pc:pc+n]
        check(original==product[root:end],"unexpected body change",hex(root))
    for pc,op in ((0xA37D66,"rax + rcx"),(0xA380F9,"rcx + rax")):
        take(stock,pc,f"or dword ptr [{op} + 0xa8], 0x20000000")
    # Full guard failures return to original helpers. The existing
    # scalar trace also ensures skipped non-growing inserts have no
    # nested calls of their own. Only these helper calls are elided.
    append_alias.scalar(stock,product,"merge")
    layout,calls = inners(before)
    check(inners(after)==(layout,calls),"changed unwind route")
    for raw in (stock,product):
        slot(raw)
    outer = parents(before)
    check(parents(after)==outer,"changed outer cleanup")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                thunks=detours(after,layout,strict=strict),inner_landings=calls,outer_landings=outer,
                name=dict(clone_failure="no name cleanup",before_transfer="0xa2b5b6",
                          after_transfer="0xa2b802",sentinel=hex(link.EMPTY),
                          temporary="rsp+0x18",cleanup=["0xa37f95","0xa37f79"]),
                pool=dict(dispose="0xa285dd",splice="0xa285b2",worker_destructor="0x14c7c47"),
                assumptions=["Synchronous ordinary C++ exceptions, matching observable state and "
                             "callback/allocator behavior at each corresponding call. Live valid objects.",
                             "SysV private stack, intact spills and TLS. Unwinding restores nonvolatile "
                             "registers. Finite pool links, nonthrowing caller cleanup and valid outputs.",
                             "No claim of rollback after an exception. No concurrent observer, fault, "
                             "signal, cancellation or foreign exception is covered."])


def assembly():
    """Our own stand-ins at the original return and cleanup PCs. Only
    the metadata comes from the images. A trap is an unexpected return.
    R12 points to the C++ trial. Bits record visited cleanup blocks.
    """
    out = ['.section .personality,"aw",@progbits','.quad __gxx_personality_v0']
    def body(name,root,code):
        out.extend([f'.section .{name},"ax",@progbits',f'.global trial_{name}',
                    f'trial_{name}:',f'.L{name}:',code.replace('@',f'-{root:#x},0x90')])
    six = "push %rbp; push %r15; push %r14; push %r13; push %r12; push %rbx"
    for name,root,allocation,reserve in (("keys",KEYS,0xA2B25A,8),("rows",ROWS,0xA3820D,56)):
        body(name,root,six+f"""
        sub ${reserve},%rsp
        mov (%r12),%rax
        .org {allocation+3:#x}@
        call *%rax
        ud2
        """)
    body("insert",INSERT,six+"""
        sub $40,%rsp
        mov $1234,%r14
        mov (%r12),%rax
        cmpl $7,16(%r12)
        je 1f
        cmpl $10,16(%r12)
        je 1f
        .org 0xa2b5b9@
        call *%rax
        ud2
    1:  movq $0,(%r9)
        .org 0xa2b803@
        call *%rax
        ud2
    """)
    body("scale",SCALE,"""
        push %r15; push %r14; push %rbx
        sub $16,%rsp
        cmpl $3,16(%r12)
        je 1f
        .org 0xa3802b@
        call .Lkeys
        ud2
    1:  .org 0xa380e2@
        call .Lrows
        ud2
    """)
    # 0/1 unit key/row, 2/3 scaled key/row, 4 clone failure,
    # 5..7 owned name, 8..10 default; retain, allocation, release.
    body("merge",MERGE,six+"""
        sub $88,%rsp
        mov %rdi,%r12
        xor %ebp,%ebp
        mov (%r12),%rax
        mov 16(%r12),%ecx
        test %ecx,%ecx
        je 1f
        cmp $1,%ecx
        je 2f
        cmp $3,%ecx
        jbe 3f
        cmp $4,%ecx
        je 4f
        cmp $7,%ecx
        jbe 5f
        jmp 7f
    1:  .org 0xa37d2d@
        call .Lkeys
        ud2
    2:  .org 0xa37d4c@
        call .Lrows
        ud2
    3:  .org 0xa37e30@
        call .Lscale
        ud2
    4:  .org 0xa37e7e@
        call *%rax
        ud2
    5:  mov %r12,24(%rsp)
        cmp $5,%ecx
        jne 6f
        .org 0xa37ea2@
        call *%rax
        ud2
    6:  lea 24(%rsp),%r9
        .org 0xa37ed1@
        call .Linsert
        ud2
    7:  xor %r14d,%r14d
        mov %r14,24(%rsp)
        cmp $8,%ecx
        jne 8f
        .org 0xa37f17@
        call *%rax
        ud2
    8:  lea 24(%rsp),%r9
        .org 0xa37f46@
        call .Linsert
        ud2
        .org 0xa37f79@
        mov %rax,%rdi
        orl $4,20(%r12)
        cmp %r14,24(%rsp)
        je 9f
        ud2
        .org 0xa37f95@
        mov %rax,%rdi
        orl $1,20(%r12)
        cmpq $0,24(%rsp)
        je 9f
        orl $2,20(%r12)
    9:  .org 0xa37fb1@
        call *8(%r12)
        ud2
    """)
    body("worker",WORKER,"""
        push %rbp; mov %rsp,%rbp
        push %r15; push %r14; push %r13; push %r12; push %rbx
        sub $344,%rsp
        mov %rdi,%r12
        mov %rbp,24(%r12)
        sub $8,%rsp
        push $0
        .org 0x14c76af@
        call .Lmerge
        ud2
        .org 0x14c7bce@
        mov %rax,%rdi
        mov %rbp,32(%r12)
        orl $16,20(%r12)
        .org 0x14c7c40@
        orl $32,20(%r12)
        .org 0x14c7c4f@
        call *8(%r12)
    """)
    body("load",LOAD,six+"""
        sub $1400,%rsp
        mov %rdi,%r12
        mov %rsp,24(%r12)
        movq $0,(%rsp)
        test %esi,%esi
        jne 1f
        .org 0x1c7485e@
        call .Lmerge
        ud2
    1:  .org 0x1c74954@
        call .Lmerge
        ud2
        .org 0x1c75599@
        jmp 2f
        .org 0x1c7559b@
    2:  mov %rax,%rdi
        mov %rsp,32(%r12)
        orl $8,20(%r12)
        .org 0x1c755ab@
        call *8(%r12)
    """)
    return "\n".join(out)


RUNNER = r"""
#include <dlfcn.h>
#include <unwind.h>
#include <cstddef>
#include <cstdint>
struct Trial {
    void (*raise)();
    void (*resume)(_Unwind_Exception*);
    unsigned stage, marks;
    uintptr_t before, after;
};
static_assert(offsetof(Trial,stage)==16 && offsetof(Trial,marks)==20 &&
              offsetof(Trial,before)==24 && offsetof(Trial,after)==32);
using Routine = void (*)(Trial*,unsigned);
static void raise_error() { throw 617; }
int main() {
    auto handle=dlopen("./fixture.so",RTLD_NOW|RTLD_LOCAL);
    if(!handle) return 1;
    const char* names[]={"trial_load","trial_load","trial_worker","trial_merge"};
    unsigned cases=0;
    for(unsigned caller=0; caller<4; ++caller){
        auto fn=reinterpret_cast<Routine>(dlsym(handle,names[caller]));
        if(!fn) return 2;
        for(unsigned stage=0; stage<11; ++stage){
            if((caller==3)!=(stage>=4 && stage<8)) continue;
            if(caller<2 && (stage==2 || stage==3)) continue;
            Trial t{raise_error,_Unwind_Resume,stage,0,0,0};
            try { fn(&t,caller); return 3; }
            catch(int value){ if(value!=617) return 4; }
            unsigned outer=caller<2 ? 8 : caller==2 ? 48 : 0;
            unsigned inner=stage<5 ? 0 : stage<7 ? 3 : stage==7 ? 1 : 4;
            if(t.before!=t.after || t.marks!=(inner|outer)) return 5;
            ++cases;
        }
    }
    return cases==21 ? 0 : 6;
}
"""


def native(stock,product):
    # The fixture contains only our stand-ins and non-executable metadata.
    # In particular, no game text, data or ELF constructor is loaded.
    if __package__:
        from . import native_frames as frames
    else:
        import native_frames as frames
    sites = {"keys":KEYS,"insert":INSERT,"merge":MERGE,"scale":SCALE,"rows":ROWS,
             "worker":WORKER,"load":LOAD}
    with tempfile.TemporaryDirectory(prefix="marker-frames-") as temp:
        path = Path(temp)
        def run(*cmd):
            subprocess.run(cmd,cwd=path,check=True)
        (path/"trial.cpp").write_text(RUNNER)
        run("g++","-std=c++20","-O2","trial.cpp","-ldl","-o","runner")
        label = frames.product_mode(product)
        for image,label in ((stock,"original"),(product,label)):
            tables = frames.metadata(image,label)
            parts = [assembly()]
            script = """PHDRS {
            headers PT_LOAD FILEHDR PHDRS FLAGS(4);
            code PT_LOAD FLAGS(5); low PT_LOAD FLAGS(4);
            writable PT_LOAD FLAGS(6); dynamic PT_DYNAMIC FLAGS(6);
            HIGH
            search 0x6474e550 FLAGS(4); stack 0x6474e551 FLAGS(6);
            }
            SECTIONS {
            . = SIZEOF_HEADERS;
            .hash : { *(.hash) } :headers
            .gnu.hash : { *(.gnu.hash) } :headers
            .dynsym : { *(.dynsym) } :headers
            .dynstr : { *(.dynstr) } :headers
            .rela.dyn : { *(.rela.*) } :headers
            """
            for name,pc in sites.items():
                script += f".{name} {pc:#x} : {{ *(.{name}) }} :code\n"
            low,high = [],[]
            for num,(pc,(name,raw)) in enumerate(sorted(tables.items())):
                sec = f".metadata{num}"
                (path/f"table{num}").write_bytes(raw)
                parts.append(f'.section {sec},"a",@progbits\n.incbin "table{num}"')
                upper = pc>abi.PERSONALITY
                seg = ":high" if upper else ":low"
                if name==".eh_frame_hdr":
                    seg += " :search"
                (high if upper else low).append(f"{sec} {pc:#x} : {{ *({sec}) }} {seg}")
            script = script.replace("HIGH","high PT_LOAD FLAGS(4);" if high else "")
            script += "\n".join(low)+"""
            .personality 0x47c75a8 : { *(.personality) } :writable
            .dynamic : { *(.dynamic) } :writable :dynamic
            """+"\n".join(high)+"\n}"
            (path/"fixture.ld").write_text(script)
            (path/"trial.S").write_text("\n".join(parts)+"\n")
            run("g++","-c","trial.S","-o","trial.o")
            run("ld","-shared","-z","noexecstack","--no-eh-frame-hdr","-T","fixture.ld",
                "trial.o","-o","fixture.so")
            elf = ELFFile(io.BytesIO((path/"fixture.so").read_bytes()))
            for name,pc in sites.items():
                check(elf.get_section_by_name("."+name)["sh_addr"]==pc,"fixture PC")
            hdr, = [s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_EH_FRAME"]
            check(tables[hdr["p_vaddr"]]==(".eh_frame_hdr",hdr.data()),"fixture table")
            for n,(pc,(_,raw)) in enumerate(sorted(tables.items())):
                sec = elf.get_section_by_name(f".metadata{n}")
                seg, = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                        s["p_vaddr"]<=pc and pc+len(raw)<=s["p_vaddr"]+s["p_filesz"]]
                check(seg["p_flags"]==4 and sec["sh_addr"]==pc and sec.data()==raw,"fixture metadata")
            run("./runner")
            # Drop just the default-name cleanup from our temporary
            # fixture, keeping the ULEB field width and all ranges. The
            # runner must catch the same exception but miss its trace bit.
            section = next(s for s in elf.iter_sections() if
                           s["sh_addr"]<=0x4310F59<s["sh_addr"]+s["sh_size"])
            with (path/"fixture.so").open("r+b") as trial:
                offset = section["sh_offset"]+0x4310F59-section["sh_addr"]
                trial.seek(offset)
                check(trial.read(2)==b"\xe9\x05","negative fixture location")
                trial.seek(offset)
                trial.write(b"\x80\0")
            check(subprocess.run(["./runner"],cwd=path).returncode==5,"unnoticed missing cleanup")
    return {"original":21,{"ordered":"v10","v11":"v11","v11s":"v11s"}.get(label,"v9"):21,
            "omitted_pad_detected":2}


if __name__=="__main__":
    from alias_build import programs
    from compare import OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    parser.add_argument("--native",action="store_true")
    args = parser.parse_args()
    check(Path(args.output).name==args.output and args.output.endswith(".json"),"output")
    images = programs()
    result = verify(*images)
    if args.native:
        print(json.dumps(native(*images)))
    (OUT/args.output).write_text(json.dumps(result,indent=2)+"\n")
