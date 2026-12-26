"""Write footprint of the hyperlane distance callback in both images.

Follow ordinary control flow through the A* search and path builder.
Worker count, ordering of workers and the scheduler join are immaterial.
We require in-bounds typed accesses, the actual CGalacticObject virtual
binding and valid vertex counts. These imply that both search workspaces
fit. The worker handle vector is different and has no size constraint.
"""
from collections import defaultdict
import hashlib
import io
import struct

from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile


DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
JOB = 0x174C8F0
BODY = 0x1749D60
SEARCH = 0x174A1B0
PATH = 0x174AB10
RETURNS = {JOB:0x174C961,BODY:0x1749DED,SEARCH:0x174AAF2,PATH:0x174ACDB,
           0x174B050:0x174B255,0x174B770:0x174B975,0x174B5C0:0x174B76A,
           0x174ACF0:0x174AD78,0x174B260:0x174B2E8,0x10E2A40:0x10E2AC8}
GETTERS = {0x174A39E,0x174A3AB,0x174A7C1,0x174A7CE,0x174A8BE,0x174A8CB}
SAVED = {"rbx","rbp","r12","r13","r14","r15","rsp"}
# Entry types used by each callee are obligations at every call site.
# "local" includes the caller's work buffers. The three matrix objects
# themselves are read only through their payload pointers at offset 8.
INPUT = {JOB:dict(rdi="node"),BODY:dict(rdi="context",rsi="local"),
         SEARCH:dict(rdx="distance",rcx="matrix",r8="metric",r9="hops"),
         PATH:dict(rdi="vertices",rdx="distance",rcx="matrix",r9="hops"),
         0x174B050:dict(rdi="local",rdx="local",rcx="local"),
         0x174B770:dict(rdi="local",rdx="local",rcx="local"),
         0x174B5C0:dict(rdi="local",rdx="local"),
         0x174ACF0:dict(rdi="local"),0x174B260:dict(rdi="local"),0x10E2A40:dict(rdi="local"),
         0x8002B0:dict(rdi="vertices"),0x802990:{},0x34FE5B0:{}}
FIELDS = {("node",0):"batch",("batch",0x28):"context",
          ("context",0):"matrix",("context",8):"metric",("context",16):"hops",
          ("matrix",8):"distance",("metric",8):"euclidean",("hops",8):"steps"}
WRITABLE = {"local","distance","euclidean","steps","vertices","status"}
ARMS = {0x174B06E:0x174B125,0x174B78E:0x174B845,0x174B5DB:0x174B68A,
        0x174AD0C:0x174AD5D,0x174B27C:0x174B2CD,0x10E2A5C:0x10E2AAD}


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def expect(data,pc,*ops):
    for op in ops:
        i = next(DIS.disasm(data[pc:pc+15],pc,1),None)
        check(i and (i.mnemonic+" "+i.op_str).strip()==op,(hex(pc),op))
        pc += i.size
    return pc


def bindings(data):
    elf = ELFFile(io.BytesIO(data))
    rels = struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
    required = {0x45B6D30:0x45B6F10,0x45B6F18:0x39180AC,0x45B6D38+0x58:0xA2F560}
    check(sorted(r for r in rels if r[0] in required)==sorted((a,8,v) for a,v in required.items())
          and data[0x39180AC:0x39180BE]==b"15CGalacticObject\0","coordinate vtable")
    expect(data,0xA2F560,"lea rax, [rdi + 0x4c8]","ret")
    expect(data,0x34FE5B0,"shl rsi, 0x20","mov eax, edi","or rax, rsi","ret")
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    for pc,name in ((0x8002B0,"memset"),(0x802990,"hypotf")):
        ins = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(ins.mnemonic=="jmp" and ins.op_str.startswith("qword ptr [rip + "),"PLT")
        check([(r["r_info_type"],symbols.get_symbol(r["r_info_sym"]).name)
               for r in plt.iter_relocations() if r["r_offset"]==pc+ins.size+ins.disp]==[(7,name)],
              ("unexpected external",name))
    for pc,node in ((0x174BD84,"rbp"),(0x174C01C,"rbx")):
        expect(data,pc,f"lea rax, [rip + {JOB-pc-7:#x}]",f"mov qword ptr [{node} + 0x18], rax")
    expect(data,0x1749CB2,"mov rdi, r12","call 0x1749d60")
    for pc in GETTERS:
        expect(data,pc,"call qword ptr [rax + 0x58]")
        # Each receiver is a live CGalacticObject by hypothesis. The
        # first call of the first pair copies the receiver from r15.
        if pc==0x174A39E:
            expect(data,pc-6,"mov rax, qword ptr [r15]","mov rdi, r15")
        else:
            expect(data,pc-3,"mov rax, qword ptr [rdi]")


def no_growth(data):
    # With size strictly below capacity every insertion bypasses new[]
    # and the virtual release helper. Validate the comparisons themselves.
    for start in (0x174B066,0x174B786):
        expect(data,start,"movsxd r14, dword ptr [rdi + 0x14]","cmp r14d, dword ptr [rdi + 0x10]",
               f"jne {ARMS[start+8]:#x}")
    expect(data,0x174B5D3,"movsxd r15, dword ptr [rdi + 0x14]","cmp r15d, dword ptr [rdi + 0x10]",
           "jne 0x174b68a")
    # The two local vectors and the borrowed distance view save the very
    # same pointer as both current data and original data. No linked
    # helper on this path may rebind it before the equality tests.
    expect(data,0x174A304,"mov qword ptr [rbp - 0x88], rax","mov byte ptr [rbp - 0x80], 1",
           "mov qword ptr [rbp - 0x98], rax","mov dword ptr [rbp - 0x90], edx",
           "mov dword ptr [rbp - 0x8c], 0")
    expect(data,0x174AB5B,"mov qword ptr [rbp - 0x48], rcx","mov byte ptr [rbp - 0x40], 1",
           "mov qword ptr [rbp - 0x58], rcx","mov dword ptr [rbp - 0x50], eax",
           "mov dword ptr [rbp - 0x4c], 0")
    expect(data,0x1749DB7,"mov qword ptr [rsp + 0x18], r15","mov byte ptr [rsp + 0x20], 0",
           "mov qword ptr [rsp + 8], r15")
    for pc in (0x174AD0C,0x174B27C,0x10E2A5C):
        expect(data,pc-8,"mov rax, qword ptr [rdi + 8]","cmp rax, qword ptr [rdi + 0x18]",
               f"je {ARMS[pc]:#x}")


def transitions(code):
    """Project all normal routes onto status checks and updates.

    Include the zero pop-count branch as a possible skip. On the first
    pop it is impossible since the seed insertion just stored size one.
    Later, skipping a decrement of zero cannot increase the heap size.
    """
    seed,pop,done,closed,opened = 0x174A425,0x174A5C6,0x174A5CE,0x174A69B,0x174A6CF
    old,new,mark,insert,path,ret = 0x174A744,0x174A83C,0x174A85F,0x174A94D,0x174AACD,RETURNS[SEARCH]
    more = {pop,closed,ret}
    events = {SEARCH,seed,pop,done,closed,opened,old,new,mark,insert,path,ret}
    guards = {closed:({opened},more),opened:({new},more|{old})}
    edges = {SEARCH:{seed,ret},seed:{pop},pop:{done},done:more|{path},
             old:more,new:{mark},mark:{insert},insert:more,path:{ret}}
    def children(pc):
        i = code[pc]
        if i.mnemonic.startswith("j") and pc!=0x174A211:
            yield i.operands[0].imm
        if i.mnemonic!="jmp":
            yield pc+i.size
    def first(roots):
        seen = set()
        work = list(roots)
        while work:
            pc = work.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc not in events:
                work.extend(children(pc))
        return seen
    for pc,targets in edges.items():
        scope = first(children(pc))
        check(scope & events==targets,("status transition",hex(pc)))
        if pc!=SEARCH:
            check(all(k>seed for k in scope),"reinitialization")
    for pc,pair in guards.items():
        for dest,targets in zip(children(pc),pair,strict=True):
            active = first([dest])
            check(active & events==targets and min(active)>seed,("status guard",hex(pc)))
    # The update arm must still use the candidate index checked at the
    # two guards. On that path no call intervenes before the link store.
    update = first([0x174A6D5])
    pred = defaultdict(set)
    for pc in update-events:
        for dest in children(pc):
            pred[dest].add(pc)
    pending = [old]
    covered = set()
    while pending:
        pc = pending.pop()
        if pc in covered:
            continue
        covered.add(pc)
        pending.extend(pred[pc])
        i = code[pc]
        check(i.mnemonic!="call" and all(alias(i.reg_name(r))!="r15" for r in i.regs_access()[1]),
              "changed link index")


def workspace(data,sites):
    """Induct up to a hypothetical *first* overflow, using only the
    non-growing prefixes and the instructions guarding each growth arm.

    N = registry bound + 1, M = length of the galactic object collection.
    No ranking assumption about the A* priority comparison is needed.
    """
    expect(data,0x174DE60,"push rax","lea rax, [rip + 0x3381830]","mov esi, 0x370",
           "add rsi, qword ptr [rax]","lea rdi, [rip + 0x307b959]","call 0x1748e60")
    expect(data,0x1748E74,"mov r12, rsi","mov r15, rdi","mov rax, qword ptr [rip + 0x33793ef]",
           "mov ebx, dword ptr [rax + 0x24]")
    expect(data,0x1748FBA,"mov r14d, dword ptr [r12 + 0x14]","test r14d, r14d","jle 0x1749048")
    expect(data,0x174A1E0,"mov rax, qword ptr [rip + 0x3378089]","mov eax, dword ptr [rax + 0x24]",
           "lea edx, [rax + 1]","movsxd r14, edx","mov r13, rsp","lea rcx, [r14*4 + 0xf]",
           "and rcx, 0xfffffffffffffff0","sub r13, rcx","mov rsp, r13","cmp eax, 0x7fffffff",
           "mov qword ptr [rbp - 0x38], rsi","mov dword ptr [rbp - 0x30], edx","jae 0x174a228",
           "mov eax, edx")
    expect(data,0x174A2B7,"mov rbx, rsp","lea rcx, [r14 + r14*2]","lea rcx, [rcx*8 + 0xf]",
           "and rcx, 0xfffffffffffffff0","sub rbx, rcx","mov rsp, rbx","shl rax, 3",
           "lea rdx, [rax + rax*2]","mov rdi, rbx","xor esi, esi","call 0x8002b0",
           "mov rsi, qword ptr [rbp - 0x38]","mov edx, dword ptr [rbp - 0x30]",
           "mov rax, rsp","shl r14, 4","sub rax, r14","mov rsp, rax")
    expect(data,0x174AB2A,"lea rax, [rip + 0x3384b67]","mov rax, qword ptr [rax]",
           "movsxd rax, dword ptr [rax + 0x384]","mov rcx, rsp","lea rdx, [rax*8 + 0xf]",
           "and rdx, 0xfffffffffffffff0","sub rcx, rdx","mov rsp, rcx")
    check(0x174DE68+0x3381830==0x174AB31+0x3384B67 and 0x370+0x14==0x384 and
          0x1748E81+0x33793EF==0x174A1E7+0x3378089,"count sources")
    # Seed push into an empty N-slot heap, followed by the first pop.
    # Subsequent pushes require a fresh status, set to 1 before insertion.
    # Popping can only replace status with 2. All heap-index writes are
    # confined to bytes [2,4) in each four-byte record after initialization.
    expect(data,0x174A416,"lea rdi, [rbp - 0xa0]","lea rdx, [rbp - 0x40]",
           "lea rcx, [rbp - 0x2a]","call 0x174b050","movsx rax, word ptr [rbp - 0x2a]",
           "mov word ptr [r13 + rax*4 + 2], 0","mov ecx, dword ptr [rbp - 0x8c]",
           "mov rsi, qword ptr [rbp - 0x38]","jmp 0x174a45e")
    for pc in (0x174B144,0x174B864):
        expect(data,pc,"add r14, 1","lea eax, [r8 + 1]","mov dword ptr [rbx + 0x14], eax")
        expect(data,pc-0x1f,"mov r8d, r14d")
    expect(data,0x174A5A0,"mov rcx, qword ptr [rbp - 0x98]","movsxd rdx, dword ptr [rbp - 0x8c]",
           "lea rax, [rdx - 1]","mov rdi, rax","shl rdi, 4","movsx rcx, word ptr [rcx + rdi + 8]",
           "mov word ptr [rbp - 0x2a], cx","test rdx, rdx","je 0x174a5ce",
           "mov dword ptr [rbp - 0x8c], eax","mov byte ptr [r13 + rcx*4], 2",
           "lea rcx, [rcx + rcx*2]","lea rax, [r14 + rcx*8]","mov qword ptr [rbp - 0x68], rax")
    expect(data,0x174A677,"mov eax, dword ptr [rdi + 8]","mov word ptr [rbp - 0x42], ax",
           "test eax, 0x8000","jne 0x174a69d","movzx edx, ax","cmp edx, r11d","jge 0x174a69d",
           "movsx edx, ax","movsxd r12, edx","mov bl, byte ptr [r13 + r12*4]",
           "cmp bl, 2","jne 0x174a6c0")
    expect(data,0x174A6C0,"lea r15, [r12 + r12*2]","mov rdx, qword ptr [rbp - 0x78]",
           "lea r8, [rdx + r15*8]","cmp bl, 1","jne 0x174a835")
    expect(data,0x174A85F,"mov byte ptr [r13 + r12*4], 1")
    expect(data,0x174A932,"mov esi, dword ptr [rbp - 0x8c]","mov word ptr [r13 + r12*4 + 2], si",
           "lea rdi, [rbp - 0xa0]","lea rdx, [rbp - 0x40]","lea rcx, [rbp - 0x42]","call 0x174b770")
    for raw in sites["status"]:
        pc = int(raw,16)
        if pc>0x174A2B7 and pc not in (0x174A5CE,0x174A85F):
            i = next(DIS.disasm(data[pc:pc+15],pc,1))
            op = i.operands[0]
            check(i.mnemonic=="mov" and op.size==2 and i.reg_name(op.mem.base)=="r13"
                  and op.mem.scale==4 and op.mem.disp==2,"overlapping status update")
    # Path links at +8 start null (memset). They can only point from a
    # nonfinalized vertex to the current finalized vertex. Once status 2
    # is written the link is immutable. Following links strictly decreases
    # first-finalization time, hence cannot visit any vertex twice.
    check(set(map(lambda x:int(x,16),sites["vertices"]))==
          {0x174A345,0x174A744,0x174A749,0x174A835,0x174A83C,0x174A85A},"vertex stores")
    expect(data,0x174A341,"lea rax, [rax + rax*2]","mov qword ptr [rbx + rax*8], r15",
           "mov qword ptr [rbp - 0x78], rbx")
    expect(data,0x174A4B2,"mov r14, qword ptr [rbp - 0x78]")
    expect(data,0x174A734,"mov rcx, qword ptr [rbp - 0x78]","lea rax, [rcx + r15*8]",
           "add rax, 0x10","mov rdx, qword ptr [rbp - 0x68]",
           "mov qword ptr [rcx + r15*8 + 8], rdx","mov qword ptr [rax], r9")
    expect(data,0x174A835,"mov qword ptr [r8], rdi","mov rcx, qword ptr [rbp - 0x68]",
           "mov qword ptr [rdx + r15*8 + 8], rcx")
    expect(data,0x174A85A,"mov qword ptr [rdx + r15*8 + 0x10], rcx")
    expect(data,0x174AAB0,"mov rdi, qword ptr [rbp - 0x68]","mov rdx, qword ptr [rbp - 0xa8]",
           "mov rcx, qword ptr [rbp - 0xc0]","mov r8, qword ptr [rbp - 0x70]",
           "mov r9, qword ptr [rbp - 0xc8]","call 0x174ab10")
    expect(data,0x174AB71,"mov qword ptr [rbp - 0x70], rdi","mov qword ptr [rbp - 0x30], rdi",
           "xor esi, esi","lea r13, [rbp - 0x60]","lea r14, [rbp - 0x30]")
    expect(data,0x174AB90,"mov rdi, r13","mov rdx, r14","call 0x174b5c0",
           "mov rax, qword ptr [rbp - 0x30]","mov rax, qword ptr [rax + 8]",
           "mov qword ptr [rbp - 0x30], rax","mov esi, dword ptr [rbp - 0x4c]",
           "test rax, rax","jne 0x174ab90")
    expect(data,0x174B695,"lea eax, [r15 + 1]","mov dword ptr [r14 + 0x14], eax")
    return dict(heap="registry[+0x24]+1",path="game[+0x384]",discover="0x174a85f",
                finalize="0x174a5ce",parents=["0x174a744","0x174a83c"])


def alias(reg):
    if reg.startswith("r") and reg[-1:] in ("b","w","d") and reg[1:-1].isdigit():
        return reg[:-1]
    if reg[:1]=="e" and len(reg)==3:
        return "r"+reg[1:]
    if reg in ("ax","bx","cx","dx","di","si","bp","sp"):
        return "r"+reg
    if reg in ("al","ah","bl","bh","cl","ch","dl","dh"):
        return "r"+reg[0]+"x"
    return "r"+reg[:2] if reg in ("dil","sil","bpl","spl") else reg


def address(i,mem,state):
    check(i.addr_size==8 and not mem.segment,"unexpected addressing mode")
    base = state.get(i.reg_name(mem.base))
    index = state.get(i.reg_name(mem.index))
    if index and mem.scale==1:
        check(not base,("two address bases",hex(i.address)))
        return index
    return base


def read(i,op,state,root):
    if op.size!=8:
        return None
    if op.type==X86_OP_REG:
        return state.get(i.reg_name(op.reg))
    if op.type!=X86_OP_MEM or op.mem.index:
        return None
    mem = op.mem
    reg = i.reg_name(mem.base)
    if reg=="rbp" and root in (SEARCH,PATH):
        return state.get(mem.disp)
    if root in (0x174B050,0x174B770,0x174B5C0) and state.get(reg)=="local" and mem.disp==8:
        # These loads must name the actual preallocated vector header.
        check(reg==("r14" if root==0x174B5C0 else "rbx"),("vector receiver",hex(i.address)))
        return "local"
    return FIELDS.get((state.get(reg),mem.disp))


def step(root,i,state,writes,calls):
    pc,name,args = i.address,i.mnemonic,i.operands
    if name.startswith("j") or name in ("nop","ret"):
        return state
    if name=="call":
        if pc in GETTERS:
            target = 0xA2F560
        else:
            check(args[0].type==X86_OP_IMM and args[0].imm in INPUT,("unknown callee",hex(pc)))
            target = args[0].imm
            for reg,kind in INPUT[target].items():
                check(state.get(reg)==kind,("call argument",hex(pc),reg,kind,state.get(reg)))
        calls[pc] = target
        return {k:v for k,v in state.items() if isinstance(k,int) or k in SAVED}
    check(name in {"push","pop","mov","movsx","movsxd","movzx","movaps","movups","movss",
                   "lea","add","sub","shl","shr","cmp","test","not","or","xor","and","xorps",
                   "cdqe","cwde","cmovae","cmovb","cmovl","cvtsi2ss","cvttss2si","mulss",
                   "subss","lock xadd"},("unsupported instruction",hex(pc),name))
    out = dict(state)
    for r in i.regs_access()[1]:
        out.pop(alias(i.reg_name(r)),None)
    # All actual stack reservations fit and are private by hypothesis.
    # Track the local variables spilled through RBP in the two dynamic
    # frames. Scalar and overlapping writes kill the full pointer fact.
    out["rsp"] = "local"
    for index,op in enumerate(args):
        # Some Capstone versions label MOVUPS memory destinations as read.
        if op.type!=X86_OP_MEM or not (op.access&CS_AC_WRITE or
                                     index==0 and name.startswith("mov")):
            continue
        kind = address(i,op.mem,state)
        if pc in (0x174C909,0x174C94A):
            check(kind=="batch" and name=="lock xadd" and i.op_str=="dword ptr [r15], edi",
                  "counter offset")
            kind = "counter"
        else:
            check(kind in WRITABLE,("unknown store",hex(pc),i.op_str,kind))
            if kind in ("distance","euclidean","steps"):
                check(name=="mov" and op.size==(2 if kind=="steps" else 8),
                      ("unexpected cache write",hex(pc)))
        writes[pc] = kind
        if root in (SEARCH,PATH) and i.reg_name(op.mem.base)=="rbp":
            lo = op.mem.disp
            check(not op.mem.index,"indexed spill")
            for key in list(out):
                if isinstance(key,int) and key<lo+op.size and lo<key+8:
                    del out[key]
            if name=="mov" and op.size==8:
                kind = read(i,args[1],state,root)
                if kind:
                    out[lo] = kind
    if name in ("mov","lea","add","sub") and args[0].type==X86_OP_REG and args[0].size==8:
        reg = i.reg_name(args[0].reg)
        if name=="lea":
            kind = address(i,args[1].mem,state)
        elif name=="mov":
            kind = read(i,args[1],state,root)
        else:
            kind = state.get(reg)
            if name=="add" and not kind:
                kind = read(i,args[1],state,root)
        if pc in (0x174A1FF,0x174A2CA):
            check(kind=="local","dynamic stack")
            kind = "status" if pc==0x174A1FF else "vertices"
        if reg=="rsp":
            check(kind in ("local","status","vertices"),"stack pivot")
            kind = "local"
        if kind:
            out[reg] = kind
    return out


def footprint(data):
    """Intersect incoming pointer facts until every back edge is stable."""
    calls,writes,guards,positions = {},{},set(),{}
    for root,ret in RETURNS.items():
        code = {i.address:i for i in DIS.disasm(data[root:ret+1] if root!=BODY else
                                                data[root:0x1749E6A],root)}
        work = [(root,dict(INPUT[root],rsp="local"))]
        incoming = {}
        while work:
            pc,state = work.pop()
            check(pc in code,("escaped routine",hex(pc)))
            if pc in incoming:
                state = {k:v for k,v in incoming[pc].items() if state.get(k)==v}
                if state==incoming[pc]:
                    continue
            incoming[pc] = state
            i = code[pc]
            if i.mnemonic=="ret":
                check(pc==ret,"unexpected return")
                continue
            nxt = step(root,i,state,writes,calls)
            if i.mnemonic.startswith("j"):
                check(i.operands[0].type==X86_OP_IMM,"indirect transfer")
                dest = i.operands[0].imm
                if pc!=0x174A211:  # unsigned registry bound <= INT32_MAX-1
                    work.append((dest,nxt))
                if pc in ARMS:
                    check(dest==ARMS[pc],"workspace guard")
                    guards.add(pc)
                    continue
            if i.mnemonic!="jmp":
                work.append((pc+i.size,nxt))
        check(ret in incoming,"missing return")
        if root==SEARCH:
            transitions(code)
        positions[hex(root)] = len(incoming)
    check(guards==ARMS.keys() and GETTERS<=calls.keys(),"missing conditional dispatch")
    check(set(calls.values())==set(INPUT)-{JOB}|{0xA2F560},"missing callee")
    sites = defaultdict(list)
    for pc,kind in sorted(writes.items()):
        sites[kind].append(hex(pc))
    check(set(sites)==WRITABLE|{"counter"},"missing destination")
    return dict(positions=positions,calls={hex(pc):hex(t) for pc,t in sorted(calls.items())},
                writes=dict(sites))


def analyze(data):
    bindings(data)
    no_growth(data)
    result = footprint(data)
    result["workspaces"] = workspace(data,result["writes"])
    return result


def verify(stock,product):
    result = analyze(stock)
    check(result==analyze(product),"different callback footprint")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                callback=hex(JOB),body=hex(BODY),**result,
                premise=[
                    "Ordinary SysV returns and private valid stack including dynamic workspaces.",
                    "Live typed task, matrix and graph storage. All index arithmetic stays within its "
                    "intended object on access. Task counter and matrices are distinct from definitions.",
                    "Actual CGalacticObject address point 0x45b6d38 at all six coordinate queries.",
                    "Stable input pointers and standard memset/hypotf.",
                    "Positive signed N and M. Valid in-range vertex indices. Distinct search vertices "
                    "represent members of the loaded galactic collection of size M."],
                scope="Only this distance callback and its ordinary subcalls. No dependence on "
                      "the number of worker handles or the completion order. No inference for "
                      "the worker loop outside this callback or unrelated tasks.")
