"""Ordering bounds for the frontend's single-task save reader.

Reason about ordinary, normally returning dispatch on the named vtables.
The thread pool may select a different worker on every launch. No timing
or measured delay is used to decide whether the frontend may continue.
"""
import io
import struct

from capstone import CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM
from elftools.elf.elffile import ELFFile
from .clear_order import DIS, check, expect, graph, patch, reach, register


FRONT = 0x171C630
QUEUE = 0x1720120
LOAD = 0x17208B0
SUBMIT = (0x171CD2B,0x171CD59)
JOIN = 0x171D033
CALLS = (0x3500A8F,0x35029E8)


def cut(edges,start,goal,*points):
    """All paths from start to goal must include one of the named points."""
    seen = set(points)
    work = [start]
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        check(pc!=goal,("order bypass",hex(start),hex(goal),list(map(hex,points))))
        seen.add(pc)
        work.extend(edges[pc])


def preserves(data,pcs,reg):
    for pc in pcs:
        ins = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(not any(register(ins.reg_name(r))==reg for r in ins.regs_access()[1]),
              ("lost identity",reg,hex(pc)))


def task(data):
    """Both paths get a fresh stack vector of length zero and capacity one.

    The allocator is required to return distinct live objects. The first
    object is the task and the second is the handle put in vector slot zero.
    Calls preserve RBX/RBP and R12..R15. Neither growth path can be taken.
    """
    end = expect(data,QUEUE,"push rbp","push r15","push r14","push r13","push r12",
                 "push rbx","push rax","mov r14, rcx","mov r15, rsi","mov r13, rdi",
                 "mov eax, dword ptr [rcx + 8]","test r8d, r8d","je 0x1720238")
    expect(data,end,"mov r12, rdx","test eax, eax","jg 0x172039f")
    expect(data,0x1720238,"test eax, eax","jg 0x172066f")
    for root,node,handle,fast,queued in ((0x172039F,"rbp","rbx",0x1720589,True),
                                         (0x172066F,"rbx","rbp",0x1720815,False)):
        pc = expect(data,root,"mov rax, qword ptr [r13]","mov esi, 0x40","mov rdi, r13",
                    "mov edx, 0x40","call qword ptr [rax + 0x10]",f"mov {node}, rax",
                    "xorps xmm0, xmm0","movaps xmmword ptr [rax], xmm0",
                    "movaps xmmword ptr [rax + 0x10], xmm0","movups xmm0, xmmword ptr [r15]",
                    "movups xmmword ptr [rax], xmm0")
        pc = expect(data,pc,f"lea rax, [rip + {LOAD-pc-7:#x}]",
                    f"mov qword ptr [{node} + 0x18], rax",
                    f"lea rax, [rip + {0x1720990-pc-18:#x}]",
                    f"mov qword ptr [{node} + 0x10], rax",f"mov qword ptr [{node} + 0x20], r13",
                    f"mov dword ptr [{node} + 0x28], 1",f"mov byte ptr [{node} + 0x2c], 0",
                    "mov rax, qword ptr [r13]","mov esi, 0x40","mov rdi, r13","mov edx, 0x40",
                    "call qword ptr [rax + 0x10]",f"mov {handle}, rax",
                    "mov dword ptr [rax], 0","mov qword ptr [rax + 8], r13",
                    f"mov qword ptr [rax + 0x10], {node}","mov byte ptr [rax + 0x18], 0",
                    "lock add dword ptr [rax], 1")
        if queued:
            pc = expect(data,pc,"lock add dword ptr [rbp + 0x28], 1","mov eax, 1",
                        "lock xadd dword ptr [r12], eax","mov ecx, eax","shr ecx, 3",
                        "xor ecx, eax","and eax, 0x7ffff","and ecx, 7","xor eax, ecx",
                        "shl ecx, 3","xor ecx, eax","xor eax, eax",
                        "lock cmpxchg qword ptr [r12 + rcx*8 + 0x80], rbp","je 0x172045e",
                        "pause","mov rax, qword ptr [r12 + rcx*8 + 0x80]","test rax, rax",
                        "jne 0x172044d","jmp 0x172043f")
            check(pc==0x172045E,"queue success")
        expect(data,pc,"lea r12, [r14 + 0xc]","mov r13d, dword ptr [r14 + 0xc]",
               "cmp r13d, dword ptr [r14 + 8]",f"jne {fast:#x}")
        expect(data,fast,"movsxd rax, r13d","mov rcx, qword ptr [r14]",
               f"mov qword ptr [rcx + rax*8], {handle}","jmp 0x1720893")
    expect(data,0x1720893,"add r13d, 1","mov dword ptr [r12], r13d","add rsp, 8","pop rbx",
           "pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def publication(data):
    """A successful claim precedes the callback. Completion is published
    by XCHG only after the ordinary return. Releasing the vector's handle
    cannot destroy the task while the frontend still owns its reference.
    """
    expect(data,0x3500A70,"push rbp","push rbx","push rax","mov cl, 1","xor eax, eax",
           "lock cmpxchg byte ptr [rdi + 0x2c], cl","sete bpl","jne 0x3500a97",
           "mov rbx, rdi","cmp qword ptr [rdi + 0x10], 0","je 0x3500aa0","mov rdi, rbx",
           "call qword ptr [rbx + 0x18]","mov al, 2","xchg byte ptr [rbx + 0x2c], al")
    code,edges,prev = graph(data,0x3502950,0x3502ADC)
    expect(data,0x3502973,"test rsi, rsi","je 0x3502a89","mov rbx, rsi")
    expect(data,0x35029CF,"mov cl, 1","xor eax, eax","lock cmpxchg byte ptr [rbx + 0x2c], cl",
           "jne 0x35029f0","cmp qword ptr [rbx + 0x10], 0","je 0x3502a98","mov rdi, rbx",
           "call qword ptr [rbx + 0x18]","mov al, 2","xchg byte ptr [rbx + 0x2c], al",
           "lock sub dword ptr [rbx + 0x28], 1","jne 0x3502a31")
    before = reach(0x3502950,edges)&reach(0x35029E8,prev)
    check(0x350297C in before and 0x35029D3 in before,"worker dispatch unreachable")
    for pc in (0x350297C,0x35029CF,0x35029D3,0x35029D8,0x35029E5):
        cut(edges,0x3502950,0x35029E8,pc)
    preserves(data,before-{0x350297C},"rbx")
    expect(data,0xB23BA0,"push r15","push r14","push r12","push rbx","push rax",
           "lock sub dword ptr [rdi], 1","jne 0xb23c20")
    expect(data,0xB23C20,"add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")


def frontend(data):
    code,edges,prev = graph(data,FRONT,0x171DC6E)
    live = reach(FRONT,edges)
    check({pc for pc in live if not edges[pc]}=={0x171D7EC} and
          {pc for pc in live if code[pc]=="call 0x1720120"}==set(SUBMIT),"frontend exits")
    expect(data,0x171CC71,"mov dword ptr [rsp + 0xac], 0","mov rsi, qword ptr [rsp + 0xa0]",
           "mov rdi, qword ptr [rsp + 0xb0]","mov rax, qword ptr [rdi]",
           "call qword ptr [rax + 0x18]","lea rax, [rsp + 0xc0]",
           "mov qword ptr [rsp + 0xa0], rax","mov dword ptr [rsp + 0xa8], 1",
           "call 0x35058b0","mov r14, rax","mov rbx, r12","lea rax, [rip + 0x30cd129]",
           "cmp byte ptr [rax], 0","je 0x171ccd9","mov rdi, rbx","mov esi, 1",
           "call 0x3501850","test eax, eax","setg r15b","jmp 0x171ccdc","xor r15d, r15d",
           "add r12, 0x400","mov rdi, r14","mov esi, 1","mov rdx, r12","call 0x3502d40",
           "mov rdi, qword ptr [rbx + 0x6d8]","sub rdi, -0x80","test al, al","je 0x171cd32",
           "call 0xb298d0","mov rdi, qword ptr [r14 + 8]","sub rdi, -0x80",
           "mov rdx, qword ptr [rbx + 0x6d8]","sub rdx, -0x80","movzx r8d, r15b",
           "lea rsi, [rsp + 0x10]","lea rcx, [rsp + 0xa0]","call 0x1720120","jmp 0x171cd70",
           "call 0xb29a10","mov r14d, eax","mov rdi, qword ptr [rbx + 0x6d8]",
           "lea rdx, [rdi + 0x80]","movzx r8d, r15b","lea rsi, [rsp + 0x10]",
           "lea rcx, [rsp + 0xa0]","call 0x1720120","test r14b, r14b","je 0x171cd70",
           "mov rdi, r12","mov esi, 1","call 0x34fe830")
    # The handle count is now one. If R15B is zero, the exact same
    # node is invoked synchronously before we retain the handle.
    expect(data,0x171CD70,"test r15b, r15b","lea r12, [rsp + 0xc0]","jne 0x171cdb6",
           "movsxd rbx, dword ptr [rsp + 0xac]","test rbx, rbx","je 0x171cdb6",
           "mov r14, qword ptr [rsp + 0xa0]","shl rbx, 3","xor ebp, ebp",
           "nop dword ptr [rax + rax]","mov rax, qword ptr [r14 + rbp]",
           "mov rdi, qword ptr [rax + 0x10]","call 0x3500a70","add rbp, 8",
           "cmp rbx, rbp","jne 0x171cda0","mov rsi, qword ptr [rsp + 0xa0]",
           "mov rax, qword ptr [rsi]","mov qword ptr [rsp + 0x20], rax","test rax, rax",
           "je 0x171cddc","lock add dword ptr [rax], 1","mov rsi, qword ptr [rsp + 0xa0]",
           "test rsi, rsi","je 0x171ce40","mov ebx, dword ptr [rsp + 0xac]",
           "test ebx, ebx","jle 0x171ce27","add rbx, -1","xor ebp, ebp",
           "mov rdi, qword ptr [rsi + rbp*8]","test rdi, rdi","jne 0x171ce15",
           "jmp 0x171ce1a","nop dword ptr [rax + rax]","mov rsi, qword ptr [rsp + 0xa0]",
           "add rbp, 1","mov rdi, qword ptr [rsi + rbp*8]","test rdi, rdi","je 0x171ce1a",
           "call 0xb23ba0","cmp rbx, rbp","jne 0x171ce00","mov rsi, qword ptr [rsp + 0xa0]",
           "mov dword ptr [rsp + 0xac], 0","mov rdi, qword ptr [rsp + 0xb0]",
           "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]")
    # Two null-success edges are impossible under handle/node lifetime.
    # No other path may enter the continuation except on a 2/3 status.
    expect(data,0x171CE40,"mov rax, qword ptr [rsp + 0x20]","mov rax, qword ptr [rax + 0x10]",
           "test rax, rax","je 0x171d033","xorps xmm0, xmm0","movss dword ptr [rsp + 0xc], xmm0",
           "lea r14, [rsp + 0x10]","lea r15, [rsp + 0xa0]","jmp 0x171ce82")
    expect(data,0x171CE70,"mov rax, qword ptr [rsp + 0x20]","mov rax, qword ptr [rax + 0x10]",
           "test rax, rax","je 0x171d033","mov al, byte ptr [rax + 0x2c]","and al, 0xfe",
           "cmp al, 2","je 0x171d033")
    expect(data,JOIN,"call 0xb86a30","mov edi, 1","call 0x165e640","mov edi, 1","call 0xd4a3d0")
    check(prev[JOIN]=={0x171CE4C,0x171CE7C,0x171CE89} and
          prev[0x171CE82]=={0x171CE68,0x171CE7C},"unexpected wait exit")
    check(not any(src<0x171CC71 or src>=0x171CE40 for pc in prev
                  if 0x171CC71<pc<0x171CE40 for src in prev[pc]),"entering task setup mid-block")
    for pc in (0x171CE45,0x171CE49,0x171CE4C,0x171CE75,0x171CE79,0x171CE7C,
               0x171CE85,0x171CE87,0x171CE89):
        check(len(prev[pc])==1,("extra poll entrance",hex(pc)))
    # A negative progress-string size branches out of the poll. Confirm
    # the nonreturning length_error helper rather than treating the adjacent
    # exception landing pad as a normal successor.
    expect(data,0x171CF33,"test ecx, ecx","js 0x171d7ed")
    expect(data,0x171D7ED,"lea rdi, [rip + 0x210ccfd]","call 0x800460")
    expect(data,0x800460,"jmp qword ptr [rip + 0x3fc5dca]")
    elf = ELFFile(io.BytesIO(data))
    plt = elf.get_section_by_name(".rela.plt")
    sym = elf.get_section(plt["sh_link"])
    check([(r["r_info_type"],sym.get_symbol(r["r_info_sym"]).name)
           for r in plt.iter_relocations() if r["r_offset"]==0x800466+0x3FC5DCA]
          ==[(7,"_ZSt20__throw_length_errorPKc")],"nonreturning progress failure")
    edges[0x171D7F4].clear()
    for sub in SUBMIT:
        cut(edges,FRONT,sub,0x171CC71)
        for point in (0x171CD70,0x171CDC1,0x171CE40,JOIN):
            cut(edges,sub,0x171D7EC,point)
    # Watch the live slot through progress callbacks and the complete
    # wait loop. Other calls must respect their borrowed argument extents.
    scope = reach(0x171CE40,edges)&reach(JOIN,prev)
    check(0x171CE89 in scope and 0x171D7EC in reach(JOIN,edges),"missing success route")
    for pc in scope:
        ins = next(DIS.disasm(data[pc:pc+15],pc,1))
        if ins.mnemonic=="call":
            continue
        check(not any(register(ins.reg_name(r))=="rsp" for r in ins.regs_access()[1]),
              ("stack movement in poll",hex(pc)))
        for op in ins.operands:
            if op.type==X86_OP_MEM and op.access & CS_AC_WRITE and ins.reg_name(op.mem.base)=="rsp":
                check(not op.mem.index and (op.mem.disp>=40 or op.mem.disp+op.size<=32),
                      ("handle clobber",hex(pc)))
    return dict(submit=list(map(hex,SUBMIT)),callback=hex(LOAD),dispatch=list(map(hex,CALLS)),
                poll=hex(0x171CE82),resume=hex(JOIN),poll_positions=len(scope),
                length_error=hex(0x171D7F4),
                waiting_calls=[hex(p) for p in sorted(scope-{JOIN}) if code[p].startswith("call")])


def readers(data):
    """Check actual table bindings and the order *within* a parser call.

    The two large field switches are not modeled. At their named arms
    require the indicated dynamic types, not that all fields take them.
    """
    elf = ELFFile(io.BytesIO(data))
    bindings = {
        0x452FB20:(0x354F200,0xB8D370,0xB8FB50),
        0x4532598:(0xC4D6E0,0x354F260,0x354F270),
    }
    for ptr in (0x4586F08,0x44F6068):
        bindings[ptr] = (0x354F200,0x1475670,0x147BC10)
    for ptr in (0x4504638,0x45395F0,0x45399F8):
        bindings[ptr] = (0x354F200,0xD4C6F0,0xD4D3B0)
    slots = {base+32+8*i:fn for base,table in bindings.items() for i,fn in enumerate(table)}
    relocations = struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
    check(sorted(r for r in relocations if r[0] in slots)==
          sorted((ptr,8,fn) for ptr,fn in slots.items()),"unexpected reader binding")
    expect(data,0x1720919,"lea rax, [rip + 0x33aed78]","mov rdi, qword ptr [rax]",
           "mov rsi, r14","mov rdx, r15","call 0xbc7f80")
    _,edges,_ = graph(data,LOAD,0x1720987)
    check(0x172094F in reach(LOAD,edges),"missing callback return")
    cut(edges,LOAD,0x172094F,0x1720929)
    expect(data,0x3552E20,"mov rax, rdi","mov rcx, qword ptr [rsi]",
           "mov rcx, qword ptr [rcx + 0x20]","mov rdi, rsi","mov rsi, rax","jmp rcx")
    expect(data,0x354F200,"push rbp","push r15","push r14","push rbx","push rax",
           "mov r14, rsi","mov rbx, rdi","mov rdi, rsi","call 0x3555840","mov r15d, eax",
           "mov rdi, rbx","mov rsi, r14","call 0x354e7a0","mov rax, qword ptr [rbx]",
           "mov rdi, rbx","call qword ptr [rax + 0x30]")
    _,edges,prev = graph(data,0x354E7A0,0x354F1F6)
    scope = reach(0x354E7A0,edges)&reach(0x354E869,prev)
    check(0x354E7B4 in scope and 0x354EF0F in reach(0x354E869,edges),"field loop")
    expect(data,0x354E7B1,"mov r12, rsi","mov r14, rdi")
    cut(edges,0x354E7A0,0x354E869,0x354E7B4)
    preserves(data,scope-{0x354E7B4},"r14")
    expect(data,0x354E860,"mov rax, qword ptr [r14]","mov rdi, r14",
           "mov rsi, r12","call qword ptr [rax + 0x28]")
    expect(data,0xB8E50E,"mov rsi, qword ptr [r14 + 0x748]","add rsi, rbx",
           "mov rdi, r15","call 0x3552e20")
    expect(data,0xC4D7C4,"mov rax, qword ptr [rbx]","mov rdi, rbx",
           "mov rsi, r12","call qword ptr [rax + 0x20]")
    expect(data,0x1475F41,"mov esi, dword ptr [r15 + 0x38]","mov rdi, r14",
           "mov rdx, r15","call 0x157e3b0")
    expect(data,0x157E4D2,"mov rax, qword ptr [rbp]","mov rdi, rbp",
           "mov rsi, rbx","call qword ptr [rax + 0x20]")
    expect(data,0xD4D41C,"call 0xb68300","test al, al","je 0xd4d441",
           "mov rax, qword ptr [rip + 0x3a7a10c]","and dword ptr [rax + 0x19b18], 0xfffffffb",
           "and byte ptr [rax + 0x19bc8], 0xfb","and byte ptr [rax + 0x19c78], 0xfb",
           "pop rbx","ret")
    return dict(tables=len(bindings),slots=len(slots),field_scope=len(scope),
                fields="0x354e869",post_read="0x354f229",conditional_clear="0xd4d42c")


def downstream(data):
    """Two post-read routes can reach the ordinary merge function.

    These are graph edges. A particular input can skip either call or
    merge a different modifier. Both require the prior field loop to
    have returned, including all synchronous nested reader calls.
    """
    routes = {}
    code,edges,prev = graph(data,0xBC7F80,0xBC8897)
    for entry,pc,reg in ((0xBC8089,0xBC8094,"rbx"),(0xBC82BC,0xBC82C7,"r15")):
        expect(data,entry,"lea rdi, [rsp + 0x218]",f"mov rsi, {reg}","call 0x3552e20",
               f"mov rdi, {reg}","call 0xb99060")
        check(pc in reach(0xBC7F80,edges) and prev[pc+5]=={pc} and prev[pc+8]=={pc+5},
              "unpaired parser return")
        cut(edges,pc,0xBC8661,pc+8)
        check(not {0xBC8094,0xBC82C7}&reach(pc+8,edges),"reentered parser")
        routes[hex(pc)] = hex(pc+8)
    # Only the prefix through the optional repair call is used. The
    # function's final tail call leaves its FDE, never a fall-through.
    expect(data,0xB990A6,"mov rdi, r14","call 0xb90390","call 0xb86980",
           "cmp byte ptr [rax + 0xa0d], 0","je 0xb990d3")
    expect(data,0xB990D3,"mov rdi, r14","call 0xb94fc0")
    for start,end,call,callee in (
            (0xB8FB50,0xB90387,0xB902A7,0x1B81B90),
            (0x1B81B90,0x1B81BD0,0x1B81BB3,0x1C74320),
            (0xB94FC0,0xB96F6B,0xB967D3,0x1C74320),
            (0x1C74320,0x1C755B0,0x1C7485E,0xA37C90),
            (0x1C74320,0x1C755B0,0x1C74954,0xA37C90)):
        code,edges,_ = graph(data,start,end)
        check(call in reach(start,edges) and code[call]==f"call {callee:#x}",
              ("missing post-read edge",hex(call)))
    return dict(parser_pairs=routes,post_read_path=["0xb902a7","0x1b81bb3"],
                repair_path=["0xb990d6","0xb967d3"],merge_calls=["0x1c7485e","0x1c74954"])


def analyze(data):
    task(data)
    publication(data)
    return dict(frontend=frontend(data),readers=readers(data),downstream=downstream(data),
                premises=["Normal returns through the checked dispatches and stable vtables.",
                          "Live non-null task slot and handle, no cancellation, reuse or replacement.",
                          "Private stack and task-vector storage, matching SysV callees and allocators.",
                          "Unrelated workers, asynchronous nested jobs and progress reentry are outside this order."],
                scope="Conditional ordering within one frontend load, with x86 ordinary memory and "
                      "XCHG publication. A call to a merge routine does not establish a particular row.")
