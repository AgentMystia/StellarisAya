"""Validate both read-ahead loops and the visibility shortcut on normal edges.

Induction point: each visit to the native row header. Callbacks can change
entries, fields and vptrs or re-enter. They must preserve the saved registers,
the live backing storage of each captured range and any object still needed
by its caller. During a single row's selection the object and dispatch slot
are stable. Ordinary RAM reads are unobservable and PREFETCHT0 is a hint.
No assumption about the value or target of a future pointer is required.
"""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET, CS_AC_WRITE
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

if __package__:
    from .contracts import access, expand
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from contracts import access, expand


dis = Cs(CS_ARCH_X86,CS_MODE_64)
dis.detail = True
UPDATE = 0x360DA39
RELEASE = 0xE9D770
VISIBLE = 0x3613730
# Enclosing function extent, exclusive end of overwritten instructions.
BOUNDS = {
    UPDATE:(0x360D570,0x360DBCA,0x360DA41),
    RELEASE:(0xE9D740,0xE9D7FE,0xE9D777),
    VISIBLE:(0x36136C0,0x3613AC4,0x3613735),
}


def require(ok,reason,pc):
    if not ok:
        raise ValueError(reason,hex(pc))


def block(image,start,*expected):
    """Check the linked instructions. An integer denotes a RIP-relative target."""
    code = list(dis.disasm(image[start:start+15*len(expected)],start,count=len(expected)))
    require(len(code)==len(expected),"short block",start)
    for i,op in zip(code,expected,strict=True):
        if isinstance(op,tuple):
            reg,target = op
            dst,src = i.operands
            require(i.mnemonic=="lea" and i.reg_name(dst.reg)==reg and src.type==X86_OP_MEM
                    and src.mem.base==X86_REG_RIP and not src.mem.index and i.addr_size==8
                    and i.address+i.size+src.mem.disp==target,"method address",i.address)
        else:
            require((i.mnemonic+" "+i.op_str).rstrip()==op,"expected "+op,i.address)
    return code


def graph(stock,product,site):
    """Calls return to their successor. All other normal edges must be local.

    The graph outside the replacement is byte-identical. Exclude secondary
    entries into overwritten bytes, including the old update condition.
    """
    first,end,resume = BOUNDS[site]
    require(stock[first:site]==product[first:site] and stock[resume:end]==product[resume:end],
            "changed enclosing code",site)
    ins = {i.address:i for i in dis.disasm(stock[first:end],first)}
    edges = {}
    pending = [first]
    while pending:
        pc = pending.pop()
        if pc in edges:
            continue
        require(pc in ins,"unknown normal target",pc)
        i = ins[pc]
        dest = []
        if i.group(CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM,"unresolved jump",pc)
            dest.append(i.operands[0].imm)
        if i.mnemonic!="jmp" and not i.group(CS_GRP_RET):
            dest.append(pc+i.size)
        for target in dest:
            require(not site<target<resume or site<=pc<resume,"alternate entry",target)
        pending.extend(dest)
        edges[pc] = dest
    require(site in edges and resume in edges and any(not targets for targets in edges.values()),
            "missing path",site)
    jump = next(dis.disasm(product[site:resume],site),None)
    require(jump is not None and jump.mnemonic=="jmp" and jump.operands[0].type==X86_OP_IMM and jump.size==5 and
            product[site+5:resume]==bytes([0x90])*(resume-site-5),"invalid redirect",site)
    return ins,edges,jump.operands[0].imm


def incoming(edges,first,end):
    return {(pc,dst) for pc,out in edges.items() if not first<=pc<end
            for dst in out if first<=dst<end}


def paths(ins,edges,start,stop):
    """Observable calls and writes in one acyclic portion of a native loop."""
    pending = [(start,(),set())]
    traces = []
    while pending:
        pc,events,seen = pending.pop()
        if pc==stop:
            traces.append(list(events))
            continue
        require(pc not in seen and edges[pc],"unexpected loop or exit",pc)
        i = ins[pc]
        if i.mnemonic=="call" or any(o.type==X86_OP_MEM and o.access&CS_AC_WRITE for o in i.operands):
            events += (hex(pc),)
        pending.extend((dst,events,seen|{pc}) for dst in edges[pc])
    return sorted(traces)


def update(stock,product,ins,edges,at):
    require(incoming(edges,0x360D9FC,0x360DA8A)=={(0x360D9F6,0x360D9FC)},"update entry",UPDATE)
    block(stock,0x360D9FC,"movsxd rbp, dword ptr [r14 + 0x174]","test rbp, rbp","je 0x360dad6",
          "mov r15, qword ptr [r14 + 0x168]","shl rbp, 3","xor r13d, r13d","xor eax, eax",
          "mov qword ptr [rsp], rax","jmp 0x360da39")
    block(stock,0x360DA30,"add r13, 8","cmp rbp, r13","je 0x360da8a",
          "mov rbx, qword ptr [r15 + r13]","cmp byte ptr [rbx + 8], 0","jne 0x360da30",
          "cmp byte ptr [rbx + 9], 0","je 0x360da30","mov rax, qword ptr [rbx]",
          "mov rdi, rbx","mov rsi, qword ptr [rsp + 8]","call qword ptr [rax + 0x40]",
          "movzx eax, byte ptr [rbx + 0x10]","mov byte ptr [rbx + 0x11], al",
          "mov byte ptr [rbx + 0x10], 0","mov rax, qword ptr [rbx]","mov rdi, rbx",
          "call qword ptr [rax + 0xd8]","test al, al","je 0x360da30","mov rdi, rbx",
          "call 0x3617760","test al, al","mov rax, qword ptr [rsp]","cmovne rax, rbx",
          "mov qword ptr [rsp], rax","jmp 0x360da30")
    block(stock,0x360DA8A,"mov rbx, qword ptr [rsp]","test rbx, rbx","mov r13, qword ptr [rsp + 0x10]",
          "je 0x360dad6","cmp byte ptr [rbx + 8], 0","jne 0x360dad6",
          "mov rdi, qword ptr [r14 + 0x1f8]","test rdi, rdi","je 0x360dac3",
          "call 0x3617770","test al, al","jne 0x360dad6","mov rdi, qword ptr [r14 + 0x1f8]",
          "mov rax, qword ptr [rdi]","call qword ptr [rax + 0xd0]","mov rax, qword ptr [rbx]",
          "mov rdi, rbx","call qword ptr [rax + 0xc8]","mov qword ptr [r14 + 0x1f8], rbx",
          "mov byte ptr [r14 + 0x1f0], 0","mov byte ptr [r14 + 0x238], 0")
    # +0xb is consumed only after the second virtual call succeeds.
    for image in (stock,product):
        block(image,0x3617760,"mov al, byte ptr [rdi + 0xb]","mov byte ptr [rdi + 0xb], 0","ret")
        block(image,0x3617770,"mov al, byte ptr [rdi + 0xc]","ret")
    code = block(product,at,"lea rbx, [r13 + 0x80]","cmp rbx, rbp",f"jae {at+20:#x}",
                 "mov rbx, qword ptr [r15 + rbx]","prefetcht0 byte ptr [rbx + 8]",
                 "mov rbx, qword ptr [r15 + r13]","cmp byte ptr [rbx + 8], 0",
                 "jne 0x360da30","jmp 0x360da43")
    require(code[5].address==code[2].operands[0].imm,"skip to current row",at)
    return dict(row=paths(ins,edges,UPDATE,0x360DA30),
                selection=paths(ins,edges,0x360DA8A,0x360DAD6))


def release(stock,product,ins,edges,at,*,current=False):
    require(incoming(edges,0xE9D740,0xE9D786)==set(),"release entry",RELEASE)
    block(stock,0xE9D749,"mov r14, rdi","movsxd r13, dword ptr [rdi + 0x9c]","test r13, r13",
          "je 0xe9d7d1","mov r15, rsi","mov r12, qword ptr [r14 + 0x90]",
          "shl r13, 5","xor ebx, ebx","nop dword ptr [rax + rax]")
    block(stock,RELEASE,"mov rdi, qword ptr [r12 + rbx]","mov rax, qword ptr [rdi]",
          "mov rsi, r15","call qword ptr [rax + 0x60]","add rbx, 0x20","cmp r13, rbx",
          "jne 0xe9d770","mov r15d, dword ptr [r14 + 0x9c]","test r15d, r15d","jle 0xe9d7d1")
    block(stock,0xE9D7B0,"add rbx, 0x20","cmp r15, rbx","je 0xe9d7d1",
          "mov rax, qword ptr [r14 + 0x90]","mov rdi, qword ptr [rax + rbx + 0x10]",
          "cmp rdi, r12","je 0xe9d7b0","mov rax, qword ptr [rdi]","call qword ptr [rax]",
          "jmp 0xe9d7b0","mov dword ptr [r14 + 0x9c], 0","mov dword ptr [r14 + 0x1c], 0",
          "mov dword ptr [r14 + 0x44], 0")
    for image in (stock,product):
        block(image,0xA35030,"ret")
    # After a run of empty calls, recover the last offset before handing
    # it to the native increment. A miss rejoins before MOV RSI,R15 and CALL.
    hint = () if current else ("lea rax, [rbx + 0x200]","cmp rax, r13",
                               f"jae {at+26:#x}","mov rax, qword ptr [r12 + rax]",
                               "prefetcht0 byte ptr [rax]")
    code = block(product,at,("rsi",0xA35030),*hint,
                 "mov rdi, qword ptr [r12 + rbx]","mov rax, qword ptr [rdi]",
                 "cmp qword ptr [rax + 0x60], rsi","jne 0xe9d777","add rbx, 0x20",
                 "cmp rbx, r13",f"jne {at+7:#x}","sub rbx, 0x20","mov rsi, r15","jmp 0xe9d77d")
    if hint:
        require(code[6].address==code[3].operands[0].imm,"release hint exit",at)
    require(code[1].address==code[-4].operands[0].imm,"release reread",at)
    return dict(row=paths(ins,edges,RELEASE,0xE9D77D),names=paths(ins,edges,0xE9D7B9,0xE9D7B0),
                reset=paths(ins,edges,0xE9D7D1,0xE9D7EC))


def scratch(ins,edges):
    # Do not assume opaque callbacks destroy the two scratch values.
    # An unchanged value might survive any number of calls and iterations.
    signatures = {0x3613741:"rdi",0x361375B:"rdi",0x361384F:"rdi rsi",0x361385C:"rdi",
                  0x361386B:"rdi",0x361387A:"rdi rsi rdx",0x36138A9:"rdi rsi rdx",
                  0x36139F6:"rdi rsi rdx"}
    live = frozenset(expand("rcx rdx")|{"flags"})
    pending = [(pc,live) for pc in (0x3613735,0x3613747)]
    seen = set()
    while pending:
        pc,dirty = pending.pop()
        if not dirty or (pc,dirty) in seen:
            continue
        seen.add((pc,dirty))
        i = ins[pc]
        used,defs = access(i)
        if i.mnemonic=="call":
            require(pc in signatures,"unknown callback ABI",pc)
            used.update(expand(signatures[pc]))
        require(not dirty&used,"scratch input observed",pc)
        pending.extend((dst,dirty-defs) for dst in edges[pc])
    return len(seen)


def sibling_paths(ins,edges):
    """Summarize the shared suffix for an arbitrary visibility result.

    Count syntactic paths, without assuming all predicates are independent.
    Treat recursion as an ordinary call and stop at the next sibling reload.
    """
    active = set()
    successors = {}
    @lru_cache(maxsize=None)
    def visit(pc):
        if pc==0x3613727:
            return 1,{"reload"}
        require(pc not in active and edges[pc],"unexpected sibling cycle or exit",pc)
        active.add(pc)
        out = [visit(t) for t in edges[pc]]
        active.remove(pc)
        targets = set().union(*(dst for _,dst in out))
        if ins[pc].mnemonic=="call":
            successors[hex(pc)] = sorted(targets)
            targets = {hex(pc)}
        return sum(n for n,_ in out),targets
    count,first = visit(0x3613747)
    successors["after_getter"] = sorted(first)
    return dict(suffix_paths=count,next_calls=successors)


def visibility(stock,product,ins,edges,at,*,strict=False,child=False,precise=False):
    # First node goes straight to the virtual call. Only its successors
    # pass the redirect, including the return from a recursive child walk.
    block(stock,0x36136F5,"mov rdi, qword ptr [rsp + 0x38]","jmp 0x361373e")
    block(stock,0x3613722,"call 0x36136c0","mov rax, qword ptr [rsp + 0x10]",
          "mov rdi, qword ptr [rax + 0x78]","mov qword ptr [rsp + 0x10], rdi","test rdi, rdi",
          "je 0x3613ab2","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x80]",
          "mov ebp, eax","mov rdi, qword ptr [rsp + 0x10]","cmp qword ptr [rdi + 0x80], 0",
          "je 0x3613770","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x2c0]")
    for image in (stock,product):
        block(image,0x1E9BD00,"mov al, byte ptr [rdi + 0xb9]","ret")
    get = ("rcx",0x1E9BD00)
    load = "mov rdx, qword ptr [rdi + 0x78]"
    hints = ("prefetcht0 byte ptr [rdx]","prefetcht0 byte ptr [rdx + 0x78]",
             "prefetcht0 byte ptr [rdx + 0xb9]")
    guard = ("cmp qword ptr [rax + 0x80], rcx","jne 0x3613735")
    child_hints = ("mov rcx, qword ptr [rdi + 0x80]","prefetcht0 byte ptr [rcx]",
                   "prefetcht0 byte ptr [rcx + 0x78]","prefetcht0 byte ptr [rcx + 0x80]",
                   "prefetcht0 byte ptr [rcx + 0xb9]")
    middle = ((get,*guard) if precise else (get,*guard,*child_hints,load,*hints) if child else
              (get,*guard,load,*hints) if strict else (load,get,*hints,*guard))
    page = ("mov ecx, edi","and ecx, 0xfff","cmp ecx, 0xf46","ja 0x3613735") if precise else ()
    block(product,at,"mov qword ptr [rsp + 0x10], rdi","test rdi, rdi","je 0x3613735",
          *page,"mov rax, qword ptr [rdi]",*middle,"mov al, byte ptr [rdi + 0xb9]","jmp 0x3613747")
    require(incoming(edges,0x3613727,VISIBLE+5)=={(pc,0x3613727)
            for pc in (0x3613722,0x361376B,0x361377A,0x3613A03)},"sibling reload",VISIBLE)
    return dict(scratch_states=scratch(ins,edges),**sibling_paths(ins,edges))


def verify(stock,product,*,strict=False,child=False,current=False,precise=False):
    checks = {}
    for site,check in ((UPDATE,update),(RELEASE,release),(VISIBLE,visibility)):
        if current and site == UPDATE:
            first,end,_ = BOUNDS[UPDATE]
            require(stock[first:end] == product[first:end], "native UI update", UPDATE)
            continue
        ins,edges,at = graph(stock,product,site)
        opts = {"strict":strict,"child":child,"precise":precise} if site==VISIBLE else {}
        if site==RELEASE:
            opts["current"] = current
        proof = check(stock,product,ins,edges,at,**opts)
        calls = {hex(pc):ins[pc].op_str for pc in sorted(edges) if ins[pc].mnemonic=="call"}
        checks[hex(site)] = dict(redirect=hex(at),native_instructions=len(edges),
                                 normal_edges=sum(map(len,edges.values())),calls=calls,**proof)
    return dict(stock=hashlib.sha256(stock).hexdigest(),release=hashlib.sha256(product).hexdigest(),
                sites=checks)


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
