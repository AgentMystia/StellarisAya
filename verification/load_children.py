"""Two nested dispatch families and one field boundary in a frontend load.

Use the normal edges of the fixed images. Earlier unrelated jobs, field
handlers invoked by other readers, cancellation, reentry and exceptions
are outside these conditional results. No scheduler is executed here.
"""
from .clear_order import DIS, check, expect, graph, publication, reach, waiting
from .load_order import FRONT, JOIN, SUBMIT, cut, frontend, readers, downstream


PROGRESS = 0x4ACF6A8
FIELD = 0xB8D370
DISTANCES = 0x174C8F0
REPAIR = 0x12AC430


def field_order(data):
    """The progress write is also a locked operation before token dispatch."""
    code,edges,_ = graph(data,FRONT,0x171DC6E)
    expect(data,0x171CBC1,"mov dword ptr [rsp + 0x50], 0","lea rdi, [rsp + 0x50]",
           "call 0xb86a20")
    expect(data,0xB86A20,f"mov qword ptr [rip + {PROGRESS-0xB86A27:#x}], rdi","ret")
    expect(data,JOIN,"call 0xb86a30")
    expect(data,0xB86A30,f"mov qword ptr [rip + {PROGRESS-0xB86A3B:#x}], 0","ret")
    for sub in SUBMIT:
        cut(edges,FRONT,sub,0x171CBC9)
        cut(edges,FRONT,sub,0x171CBCE)
    check([pc for pc in sorted(reach(FRONT,edges)) if code[pc]=="call 0xb86a30"]==[JOIN],
          "unexpected direct progress reset")
    # The global is set before the task is submitted. R13 and R12 must
    # survive the two I/O queries. Both division arms meet at the XCHG.
    expect(data,FIELD,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x588","mov r12d, edx","mov r15, rsi","mov r14, rdi",
           f"mov r13, qword ptr [rip + {PROGRESS-0xB8D391:#x}]","test r13, r13",
           "je 0xb8d3df","mov rax, qword ptr [r15 + 0x30]","mov rbx, qword ptr [rax + 8]",
           "mov rax, qword ptr [rbx]","mov rdi, rbx","call qword ptr [rax + 0x80]",
           "imul rbp, rax, 0x64","mov rax, qword ptr [rbx]","mov rdi, rbx",
           "call qword ptr [rax + 0x88]","mov ecx, eax","movsxd rsi, eax","mov rax, rbp",
           "or rax, rsi","shr rax, 0x20","je 0xb8d3d5","mov rax, rbp","cqo","idiv rsi",
           "jmp 0xb8d3db","mov eax, ebp","xor edx, edx","div ecx",
           "xchg dword ptr [r13], eax","cmp r12d, 0x37e1","jg 0xb8d476",
           "cmp r12d, 0x2f6f","jg 0xb8d4ca","cmp r12d, 0x2dd0","jg 0xb8d57e",
           "cmp r12d, 0x2b74","jg 0xb8d70d")
    # 0x2cb1 lies in (0x2b74,0x2dd0]. 0x2e1c lies in (0x2dd0,0x2f6f].
    # The subtraction below wraps as a dword, so JA takes the latter arm.
    expect(data,0xB8D70D,"cmp r12d, 0x2cb0","jle 0xb8da2b",
           "cmp r12d, 0x2d63","jg 0xb8dcc2","cmp r12d, 0x2cb1","je 0xb8e509")
    expect(data,0xB8E509,"mov ebx, 0xf78","mov rsi, qword ptr [r14 + 0x748]","add rsi, rbx",
           "mov rdi, r15","call 0x3552e20")
    expect(data,0xB8D57E,"cmp r12d, 0x2ec0","jg 0xb8d8e0","cmp r12d, 0x2e1b",
           "jle 0xb8d90d","lea eax, [r12 - 0x2e53]","cmp eax, 0x41","ja 0xb8dff1")
    expect(data,0xB8DFF1,"cmp r12d, 0x2e1c","je 0xb8f08b")
    expect(data,0xB8F08B,"mov ebx, 0x1058","mov rsi, qword ptr [r14 + 0x748]",
           "add rsi, rbx","mov rdi, r15","call 0x3552e20","add rbx, qword ptr [r14 + 0x748]",
           "add r14, 0x370","mov rdi, rbx","mov rsi, r14","mov edx, 1","call 0xc26000",
           "add rsp, 0x588","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp",
           "jmp 0x174de60")
    expect(data,0x174DE60,"push rax","lea rax, [rip + 0x3381830]","mov esi, 0x370",
           "add rsi, qword ptr [rax]","lea rdi, [rip + 0x307b959]","call 0x1748e60",
           "mov dword ptr [rip + 0x307b942], 2","pop rax","ret")
    return dict(global_slot=hex(PROGRESS),publish="0x171cbce",reset=hex(JOIN),
                exchange="0xb8d3db",countries="0x2cb1",distance_update="0x2e1c")


def route(data,base,end,calls,tail=None):
    """Check the existence of local normal edges. Do not assert all the
    branch predicates will ever hold simultaneously in a real campaign."""
    if tail is None:
        code,edges,_ = graph(data,base,end)
    else:
        # Model one direct tail transfer out of this function as an exit.
        # Still require the actual transfer, its target and the boundary.
        pc,dest = tail
        check(expect(data,pc,f"jmp {dest:#x}")==end,"tail boundary")
        code,edges = {},{}
        for ins in DIS.disasm(data[base:end],base):
            pos = ins.address
            code[pos] = (ins.mnemonic+" "+ins.op_str).strip()
            targets = set()
            if ins.mnemonic.startswith("j") and pos!=pc:
                check(ins.op_str.startswith("0x"),"unresolved edge")
                targets.add(int(ins.op_str,16))
            if ins.mnemonic not in ("jmp","ret","ud2","int3"):
                targets.add(pos+ins.size)
            edges[pos] = targets
        check(pc in code and all(row<=code.keys() for row in edges.values()),"unresolved tail")
    active = reach(base,edges)
    if tail:
        check(pc in active,"unreachable tail")
    for site,target in calls.items():
        check(site in active and code[site]==f"call {target:#x}",("nested call",hex(site)))
    return edges


def after(data):
    """The merge-capable repair branch is entered after parser return.

    The user of the task is left opaque. The useful fact concerns its
    creation, independent of its subsequent behavior or execution time.
    """
    route(data,0xB99060,0xB994F1,{0xB990D6:0xB94FC0},(0xB994EC,0x274EFA0))
    route(data,0xB94FC0,0xB96F6B,{0xB96267:0x1A00610})
    route(data,0x1A00610,0x1A00BF2,{0x1A00835:0x19BFBD0})
    choices = (0x19BFDD5,0x19BFF6B,0x19BFFCF)
    route(data,0x19BFBD0,0x19C004A,{pc:0x12AF500 for pc in choices})
    route(data,0x12AF500,0x12AF54B,{},(0x12AF546,0x12A72A0))
    route(data,0x12A72A0,0x12A7677,{0x12A72E6:0x12A61E0})
    submit = (0x12A6675,0x12A66A3)
    edges = route(data,0x12A61E0,0x12A689A,{**{p:0x12AB720 for p in submit},
                  0x12A6713:0x34FF3C0,0x12A6786:0x34FF680})
    expect(data,0x12A6706,"lea rdi, [rsp + 0x1a0]","lea rsi, [rsp + 0x70]","call 0x34ff3c0")
    expect(data,0x12A677E,"lea rdi, [rsp + 0x1a0]","call 0x34ff680")
    ret, = [k for k in reach(0x12A61E0,edges) if data[k]==0xc3]
    for pc in submit:
        for barrier in (0x12A6706,0x12A6713,0x12A677E,0x12A6786):
            cut(edges,pc,ret,barrier)
    return dict(repair_choices=list(map(hex,choices)),submit=list(map(hex,submit)),
                attach="0x12a6713",join="0x12a6786")


def distance(data):
    """Each normal return after a submission must pass the join.

    The group object is stack+24 in the parent. The submitting child
    saves that address in R13 and attaches its local handle vector to it.
    The parent reloads the same stack address after the helper returns.
    """
    route(data,0x1748E60,0x17492B4,{0x174917C:0x1749B70})
    route(data,0x1749B70,0x1749C5B,{0x1749BFF:0x1749C60})
    edges = route(data,0x1749C60,0x1749D56,{0x1749CB5:0x1749D60,0x1749D16:0x1749E80,
                                              0x1749D20:0x34FF680,0x1749D2A:0x34FF0B0})
    expect(data,0x1749CBE,"lea r13, [rsp + 0x18]","mov rdi, r13","mov esi, eax",
           "call 0x34fee80")
    expect(data,0x1749D0B,"mov rdi, r13","mov esi, ebp","mov rcx, r14","mov r8, r15",
           "call 0x1749e80","lea rdi, [rsp + 0x18]","call 0x34ff680","lea rdi, [rsp + 0x18]",
           "call 0x34ff0b0")
    cut(edges,0x1749C60,0x1749D16,0x1749CBE)
    cut(edges,0x1749D16,0x1749D40,0x1749D20)
    submit = (0x174A0C0,0x174A0F1)
    edges = route(data,0x1749E80,0x174A1AF,{**{k:0x174B9A0 for k in submit},
                                           0x174A102:0x34FF3C0})
    expect(data,0x1749EA4,"mov r13, rdi")
    expect(data,0x174A0FA,"lea rsi, [rsp + 0x20]","mov rdi, r13","call 0x34ff3c0")
    for pc,slot in zip(submit,(0x174A0A7,0x174A0D7),strict=True):
        expect(data,slot,"lea r8, [rsp + 0x20]")
        cut(edges,0x1749E80,pc,slot)
        cut(edges,pc,0x174A177,0x174A102)
    cut(edges,0x1749E80,0x174A102,0x1749EA4)
    # Check the saved receiver through allocation and attachment.
    before = {pc for pc in reach(0x1749E80,edges) if 0x1749EA4<pc<0x174A102}
    for pc in before:
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(all(i.reg_name(r) not in ("r13","r13d","r13w","r13b") for r in i.regs_access()[1]),
              ("attachment register",hex(pc)))
    route(data,0x174B9A0,0x174BB95,
          {0x174BA8D:0x174BBA0,0x174BADD:0x174BBA0,0x174BB78:0x3500A70})
    return dict(submit=list(map(hex,submit)),attach="0x174a102",join="0x1749d20",
                serial_body="0x1749cb5")


def published(data):
    """Bind both the repeated and final queued records to their callbacks.

    A queue insertion is a locked compare/exchange of the node, after
    constructing a second object that holds its address and a reference.
    The order of workers taking the queue entries is immaterial.
    """
    starts = ((DISTANCES,0x174BBA0,0x174C285,0x174C970,"rdx",
               ((0x174BD84,0x174BE00,0x174BE20,"rbp","rbx","r13"),
                (0x174C01C,0x174C099,0x174C0B6,"rbx","rbp","r12"))),
              (REPAIR,0x12AB720,0x12AC428,0x12AC4A0,"r15",
               ((0x12ABA35,0x12ABAAE,0x12ABAD0,"rbp","r12","rbx"),
                (0x12ABCCE,0x12ABD47,0x12ABD64,"rbx","r12","rbp"))))
    records = {}
    for callback,start,end,release,queue,sites in starts:
        code,edges,_ = graph(data,start,end)
        active = reach(start,edges)
        check({pc for pc in active if code[pc].startswith("lock cmpxchg ")}==
              {pc for _,pc,*_ in sites},"queue sites")
        for address,pc,success,node,allocator,handle in sites:
            cut(edges,start,pc,address)
            pos = expect(data,address,f"lea rax, [rip + {callback-address-7:#x}]",
                         f"mov qword ptr [{node} + 0x18], rax",
                         f"lea rax, [rip + {release-address-18:#x}]",
                         f"mov qword ptr [{node} + 0x10], rax",
                         f"mov qword ptr [{node} + 0x20], {allocator}",
                         f"mov dword ptr [{node} + 0x28], 1",f"mov byte ptr [{node} + 0x2c], 0",
                         f"mov rax, qword ptr [{allocator}]","mov esi, 0x40",
                         f"mov rdi, {allocator}","mov edx, 0x40","call qword ptr [rax + 0x10]",
                         f"mov {handle}, rax","mov dword ptr [rax], 0",
                         f"mov qword ptr [rax + 8], {allocator}","mov qword ptr [rax + 0x10], "+node,
                         "mov byte ptr [rax + 0x18], 0","lock add dword ptr [rax], 1",
                         f"lock add dword ptr [{node} + 0x28], 1","mov eax, 1")
            if queue=="rdx":
                pos = expect(data,pos,"mov rdx, qword ptr [rsp + 0x20]")
            check(expect(data,pos,f"lock xadd dword ptr [{queue}], eax","mov ecx, eax",
                         "shr ecx, 3","xor ecx, eax","and eax, 0x7ffff","and ecx, 7",
                         "xor eax, ecx","shl ecx, 3","xor ecx, eax","xor eax, eax")==pc,"CAS index")
            slot = f"qword ptr [{queue} + rcx*8 + 0x80]"
            expect(data,pc,f"lock cmpxchg {slot}, {node}",f"je {success:#x}","pause",
                   f"mov rax, {slot}","test rax, rax",f"jne {pc+12:#x}",f"jmp {pc-2:#x}")
            records[hex(pc)] = hex(callback)
    route(data,DISTANCES,0x174C962,{0x174C93E:0x1749D60})
    route(data,REPAIR,0x12AC49A,{0x12AC47C:0x12AB420})
    return records


def inline_jobs(data):
    """On the distance route take n in [2,32] so both vectors are inline.

    EBP receives n, R12D starts at 0. On each of the first n-1 iterations
    the handle-vector length equals R12D. The last site has length n-1.
    Hence both JNE branches skip reallocation. Require all relevant slot
    addresses, counter updates and the return to the actual join.
    """
    expect(data,0x1749CBC,"mov ebp, eax","lea r13, [rsp + 0x18]","mov rdi, r13","mov esi, eax",
           "call 0x34fee80","lea rax, [rip + 0x2e6cf14]","mov qword ptr [rsp + 0x18], rax",
           "mov eax, dword ptr [rbx + 0xc]","mov dword ptr [rsp + 0x148], eax",
           "movups xmm0, xmmword ptr [rbx]","movups xmm1, xmmword ptr [rbx + 0x10]",
           "movups xmmword ptr [rsp + 0x150], xmm0","movups xmmword ptr [rsp + 0x160], xmm1",
           "mov qword ptr [rsp + 0x170], r12","mov r9d, dword ptr [rbx + 8]","lea rdx, [rsp + 8]")
    expect(data,0x34FEE88,"mov r14d, esi","mov r15, rdi","lea rax, [rip + 0x129bfb3]",
           "mov qword ptr [rdi], rax","lea rax, [rdi + 0x20]","xorps xmm0, xmm0",
           "movups xmmword ptr [rdi + 8], xmm0","mov qword ptr [rdi + 0x18], rax",
           "call 0x34f5aa0","lea rcx, [rip + 0x1032b8d]","mov qword ptr [r15 + 0x20], rcx",
           "mov qword ptr [r15 + 0x128], rax","mov r12d, dword ptr [r15 + 0x14]",
           "test r12d, r12d","jle 0x34feeec")
    expect(data,0x34FEEEC,"mov dword ptr [r15 + 0x14], 0","mov rsi, qword ptr [r15 + 8]",
           "mov rdi, qword ptr [r15 + 0x18]","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]",
           "lea rax, [r15 + 0x28]","mov qword ptr [r15 + 8], rax","mov dword ptr [r15 + 0x10], 0x20",
           "cmp r14d, 0x21","jl 0x34ff08c")
    expect(data,0x1749EA1,"mov r15d, esi","mov r13, rdi","lea rax, [rsp + 0x38]",
           "xorps xmm0, xmm0","movaps xmmword ptr [rsp + 0x20], xmm0","mov qword ptr [rsp + 0x30], rax",
           "call 0x34f5aa0","lea rcx, [rip + 0x2de7b7b]","mov qword ptr [rsp + 0x38], rcx",
           "mov qword ptr [rsp + 0x140], rax","mov ebx, dword ptr [rsp + 0x2c]",
           "test ebx, ebx","jle 0x1749efe")
    expect(data,0x1749EFE,"mov dword ptr [rsp + 0x2c], 0","mov rsi, qword ptr [rsp + 0x20]",
           "mov rdi, qword ptr [rsp + 0x30]","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]",
           "lea rax, [rsp + 0x40]","mov qword ptr [rsp + 0x20], rax",
           "mov dword ptr [rsp + 0x28], 0x20","cmp r15d, 0x21","jl 0x174a094")
    expect(data,0x174A094,"lea rax, [r13 + 0x130]","test r14, r14","je 0x174a0cb",
           "mov qword ptr [rsp], rax","mov rsi, rsp","lea r8, [rsp + 0x20]","mov rdi, r14",
           "mov rdx, qword ptr [rsp + 0x10]","mov ecx, r15d","mov r9d, dword ptr [rsp + 0xc]",
           "push r12","push 0","call 0x174b9a0","add rsp, 0x10","jmp 0x174a0fa",
           "mov qword ptr [rsp], rax","call 0x34feb90","mov rsi, rsp","lea r8, [rsp + 0x20]",
           "mov rdi, rax","mov rdx, qword ptr [rsp + 0x10]","mov ecx, r15d","mov r9d, 1",
           "push r12","push 0","call 0x174b9a0","add rsp, 0x10")
    expect(data,0x174B9B1,"mov qword ptr [rsp + 0x20], r8","mov ebx, ecx",
           "mov qword ptr [rsp + 0x18], rdx","mov qword ptr [rsp + 0x10], rsi",
           "mov r15, rdi","call 0x35058b0","mov r12, rax","lea rax, [rip + 0x309e414]",
           "cmp byte ptr [rax], 0","mov dword ptr [rsp + 8], ebx")
    expect(data,0x174BA70,"mov rax, qword ptr [rsp + 0x20]","mov qword ptr [rsp], rax",
           "mov rsi, qword ptr [rsp + 0x10]","mov rdx, qword ptr [rsp + 0x18]",
           "mov rcx, qword ptr [rsp + 0x68]","mov r8d, dword ptr [rsp + 8]","call 0x174bba0")
    expect(data,0x174BABB,"mov r12, qword ptr [rsp + 0x20]","mov qword ptr [rsp], r12",
           "mov rdi, r14","mov rsi, qword ptr [rsp + 0x10]","mov rdx, qword ptr [rsp + 0x18]",
           "mov rcx, qword ptr [rsp + 0x68]","mov ebp, dword ptr [rsp + 8]",
           "mov r8d, ebp","call 0x174bba0")
    expect(data,0x174BBA0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x28","mov qword ptr [rsp + 0x20], r9","mov ebp, r8d",
           "mov qword ptr [rsp + 0x10], rsi","mov qword ptr [rsp + 0x18], rdi",
           "mov r15, qword ptr [rsp + 0x60]","cmp dword ptr [r15 + 8], r8d","jge 0x174bd1b")
    expect(data,0x174BD1B,"cmp ebp, 2","jl 0x174bfeb","add ebp, -1","xor r12d, r12d",
           "mov dword ptr [rsp + 0xc], ebp","jmp 0x174bd53","movsxd rax, r14d",
           "mov rcx, qword ptr [r15]","mov qword ptr [rcx + rax*8], r13","add r14d, 1",
           "mov dword ptr [r15 + 0xc], r14d","add r12d, 1","mov ebp, dword ptr [rsp + 0xc]",
           "cmp r12d, ebp","je 0x174bfeb")
    expect(data,0x174BE20,"mov r14d, dword ptr [r15 + 0xc]","cmp r14d, dword ptr [r15 + 8]",
           "jne 0x174bd30")
    for addr,allocator,node in ((0x174BD53,"rbx","rbp"),(0x174BFEB,"rbp","rbx")):
        expect(data,addr,f"mov {allocator}, qword ptr [rsp + 0x18]",
               f"mov rax, qword ptr [{allocator}]","mov esi, 0x40",f"mov rdi, {allocator}",
               "mov edx, 0x40","call qword ptr [rax + 0x10]",f"mov {node}, rax","xorps xmm0, xmm0",
               "movaps xmmword ptr [rax], xmm0","movaps xmmword ptr [rax + 0x10], xmm0",
               "mov rax, qword ptr [rsp + 0x10]","mov rax, qword ptr [rax]",f"mov qword ptr [{node}], rax")
    expect(data,0x174C0B6,"mov ebx, dword ptr [r15 + 0xc]","cmp ebx, dword ptr [r15 + 8]",
           "jne 0x174c245")
    expect(data,0x174C245,"movsxd rax, ebx","mov rcx, qword ptr [r15]",
           "mov qword ptr [rcx + rax*8], r12","add ebx, 1","mov dword ptr [r15 + 0xc], ebx")


def move_handles(data):
    """Follow the empty-destination, distinct-allocator transfer, n in [2,32].

    The two allocators are addresses in different live stack frames.
    Neither input can wrap or overlap. Each doubled block moves eight
    pointers, the optional odd block moves four, the scalar tail moves
    the remaining n mod 4. The source count then drops to zero.
    """
    expect(data,0x34FF3C0,"add rdi, 8","jmp 0x34ff9f0")
    expect(data,0x34FF9F0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "push rax","mov r14, rsi","mov r13, rdi","movsxd r12, dword ptr [rdi + 0xc]",
           "test r12, r12","je 0x34ffb19")
    expect(data,0x34FFB19,"mov rdi, r13","mov rsi, r14","add rsp, 8","pop rbx","pop r12",
           "pop r13","pop r14","pop r15","pop rbp","jmp 0x34ffd20")
    expect(data,0x34FFD20,"push r15","push r14","push r12","push rbx","push rax","mov r14, rsi",
           "mov r12, rdi","mov rdi, qword ptr [rdi + 0x10]","cmp rdi, qword ptr [rsi + 0x10]",
           "je 0x34ffd51","mov rsi, qword ptr [r14]","mov edx, dword ptr [r14 + 0xc]",
           "mov rdi, r12","call 0x34fff00","mov dword ptr [r14 + 0xc], 0","jmp 0x34ffdb1")
    expect(data,0x34FFF00,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "push rax","mov r12d, edx","mov r13, rsi","mov r14, rdi","mov ebp, dword ptr [rdi + 0xc]",
           "cmp ebp, edx","jge 0x34fff60","cmp dword ptr [r14 + 8], r12d","jge 0x34ffff0")
    expect(data,0x34FFFF0,"mov r15, qword ptr [r14]","test ebp, ebp","je 0x350016d")
    expect(data,0x350016D,"xor eax, eax","cmp eax, r12d","je 0x35002fa","movsxd rbx, eax",
           "movsxd r9, r12d","lea rax, [r15 + rbx*8]","lea rdx, [rbx*8]","lea rcx, [rbx*8]",
           "add rcx, r13","lea rsi, [r9*8]","sub rsi, rdx","add rsi, -8","cmp rsi, 0x18",
           "jb 0x35002ce","shr rsi, 3","lea rdx, [rsi + rbx]","lea rdi, [rdx*8 + 8]",
           "add rdi, r13","cmp rax, rdi","jae 0x35001d7","lea rdx, [r15 + rdx*8]",
           "add rdx, 8","cmp rcx, rdx","jb 0x35002ce","add rsi, 1","mov r8, rsi",
           "and r8, 0xfffffffffffffffc","lea rdx, [r8 - 4]","mov r10, rdx","shr r10, 2",
           "add r10, 1","test rdx, rdx","je 0x350029b","mov rbp, r10",
           "and rbp, 0xfffffffffffffffe","lea rdx, [r15 + rbx*8]","add rdx, 0x30",
           "lea rdi, [rbx*8 + 0x30]","add rdi, r13","xor ebx, ebx","xorps xmm0, xmm0",
           "nop dword ptr [rax]")
    pairs = []
    for first,second in ((" - 0x30"," - 0x20"),(" - 0x10","")):
        pairs.extend([f"movups xmm1, xmmword ptr [rdi + rbx*8{first}]",
                      f"movups xmm2, xmmword ptr [rdi + rbx*8{second}]",
                      f"movups xmmword ptr [rdx + rbx*8{first}], xmm1",
                      f"movups xmmword ptr [rdx + rbx*8{second}], xmm2",
                      f"movups xmmword ptr [rdi + rbx*8{first}], xmm0",
                      f"movups xmmword ptr [rdi + rbx*8{second}], xmm0"])
    expect(data,0x3500220,*pairs,"add rbx, 8","add rbp, -2","jne 0x3500220","jmp 0x350029d")
    expect(data,0x350029B,"xor ebx, ebx","test r10b, 1","je 0x35002c1",
           "movups xmm0, xmmword ptr [rcx + rbx*8]","movups xmm1, xmmword ptr [rcx + rbx*8 + 0x10]",
           "movups xmmword ptr [rax + rbx*8], xmm0","movups xmmword ptr [rax + rbx*8 + 0x10], xmm1",
           "xorps xmm0, xmm0","movups xmmword ptr [rcx + rbx*8], xmm0",
           "movups xmmword ptr [rcx + rbx*8 + 0x10], xmm0","cmp rsi, r8","je 0x35002fa",
           "lea rax, [rax + r8*8]","lea rcx, [rcx + r8*8]","lea rdx, [r9*8]","add rdx, r13",
           "nop dword ptr [rax]","mov rsi, qword ptr [rcx]","mov qword ptr [rax], rsi",
           "add rax, 8","mov qword ptr [rcx], 0","add rcx, 8","cmp rcx, rdx","jne 0x35002e0",
           "mov dword ptr [r14 + 0xc], r12d","add rsp, 8","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","ret")
    expect(data,0x174A10C,"test rsi, rsi","je 0x174a166","mov ebx, dword ptr [rsp + 0x2c]",
           "test ebx, ebx","jle 0x174a153")


def analyze(data):
    frontend(data)
    readers(data)
    downstream(data)
    waiting(data)
    publication(data)
    inline_jobs(data)
    move_handles(data)
    return dict(fields=field_order(data),distance=distance(data),repair=after(data),
                queued_callbacks=published(data),distance_handle_transfer=dict(
                    worker_count=[2,32],capacity=32,copy_blocks=[8,4,1],wait="0x34ff680"),
                scope=[
                    "Ordinary frontend load with the same live progress pointer throughout field reads.",
                    "The field exchange orders only earlier writes by the reader itself.",
                    "Distance handles on the queued inline path transfer before the next field. "
                    "Assume private frames, stable tasks, live references and normal SysV returns.",
                    "Repair submissions through the checked parser-return edge are after synchronous field reads.",
                    "No claim that dispatch is taken, that callbacks mark these rows, or that all other jobs join. "
                    "Unresolved work includes asynchronous offspring, progress reentry and independent workers."])
