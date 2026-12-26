"""Prove the fresh-output invariant for six actual stack constructions.

Input objects, including their live buffers, exist before the current call.
Assume the SysV private stack, independent successful array allocations,
and callbacks that preserve the other live objects. Between the five
constructions track address copies through all ordinary predecessors,
including spills and reloads. The two stack-to-stack copies use a live
previously constructed source, not an external-buffer separation axiom.
"""
import struct

from capstone import CS_AC_WRITE
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from .marker_visibility import sha
from .append_alias import callers, group, ownership, scalar, sequence
from .clear_order import DIS, check, graph, register


WIDTH = 0xB8
COPY = 0xA3E980
DROP = 0xEA1BC0
SAVED = {"rbx","rbp","r12","r13","r14","r15","rsp"}
CHAIN = (
    (0x187DDA2,0x248,("entry_rdi",0)), (0x187DE7D,0x248,None),
    (0x187DF3D,0x190,("entry_rdi",0)), (0x187E002,0x190,None),
    (0x187E01E,0x300,("entry_rsi",0x150)),
    (0x187E04E,0x0D8,("stack",0x300)), (0x187E112,0x0D8,None),
    (0x187E13B,0x020,("stack",0x300)), (0x187E20A,0x020,None),
    (0x187E3ED,0x300,None),
)
FIRST = ((0x2352D56,0x110,("entry_rdi",0x480)),)


def shift(value,offset):
    return (value[0],value[1]+offset) if value is not None else None


def location(i,mem,known):
    if mem.index or mem.segment:
        return None
    return shift(known.get(i.reg_name(mem.base)),mem.disp)


def transfer(i,known,frame,live):
    """Drop a fact on any partial register or stack-slot overwrite."""
    if i.mnemonic=="nop":
        return known
    out = dict(known)
    for reg in i.regs_access()[1]:
        name = register(i.reg_name(reg))
        check(name!="rsp",("moving frame",hex(i.address)))
        out.pop(name,None)
    for op in i.operands:
        if op.type!=X86_OP_MEM or not op.access&CS_AC_WRITE:
            continue
        token = location(i,op.mem,known)
        check(token and token[0]=="stack",("unresolved store",hex(i.address)))
        lo = token[1]
        hi = lo+op.size
        check(0<=lo<hi<=frame,"store outside reservation")
        # The only caller writes into an already constructed object are
        # the base vptr assignments. Never assume live headers unchanged.
        if hi>32:
            check(lo in live and op.size==8,("unexpected modifier write",hex(i.address)))
        for key in list(out):
            if isinstance(key,int) and lo<key+8 and key<hi:
                del out[key]
    if i.mnemonic not in ("mov","lea","add") or i.operands[0].size!=8:
        return out
    target,source = i.operands
    value = None
    if i.mnemonic=="add" and target.type==X86_OP_REG and source.type==X86_OP_IMM:
        value = shift(known.get(i.reg_name(target.reg)),source.imm)
    if i.mnemonic=="lea" and source.type==X86_OP_MEM:
        value = location(i,source.mem,known)
    if i.mnemonic=="mov" and source.size==8:
        if source.type==X86_OP_REG:
            value = known.get(i.reg_name(source.reg))
        elif source.type==X86_OP_MEM:
            address = location(i,source.mem,known)
            if address and address[0]=="stack":
                value = known.get(address[1])
    if value is not None:
        if target.type==X86_OP_REG:
            out[i.reg_name(target.reg)] = value
        elif target.type==X86_OP_MEM:
            out[location(i,target.mem,known)[1]] = value
    return out


def stack(data,base,end,frame,stop,events):
    """A meet over all incoming paths, stopping immediately after the last call."""
    first = sequence(data,base,"push rbp","push r15","push r14","push r13","push r12",
                     "push rbx",f"sub rsp, {frame:#x}")
    code,edges,prev = graph(data,base,end)
    check((8+6*8+frame)%16==0,"call alignment")
    slots = sorted(offset for _,offset,src in events if src)
    check(slots and slots[0]>=32 and slots[-1]+WIDTH==frame and
          all(i+WIDTH<=j for i,j in zip(slots,slots[1:])),"stack object bounds")
    check(prev[stop]=={events[-1][0]} and code[events[-1][0]].startswith("call "),
          "unexpected continuation")
    incoming = {}
    todo = [(first,0,frozenset(),dict(rsp=("stack",0),rdi=("entry_rdi",0),rsi=("entry_rsi",0)))]
    while todo:
        pc,count,live,known = todo.pop()
        if pc in incoming:
            old_count,old_live,old = incoming[pc]
            check((count,live)==(old_count,old_live),("inconsistent lifetimes",hex(pc)))
            known = {k:v for k,v in old.items() if known.get(k)==v}
            if known==old:
                continue
        incoming[pc] = count,live,known
        if pc==stop:
            check(count==len(events),"missing construction")
            continue
        check(first<=pc<stop and edges[pc],("unexpected control transfer",hex(pc)))
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        if i.mnemonic=="call":
            check(count<len(events),"extra call")
            at,offset,source = events[count]
            check(pc==at and i.op_str==hex(COPY if source else DROP),("wrong call",hex(pc)))
            check(known.get("rdi")==("stack",offset),("destination",hex(pc)))
            if source:
                check(known.get("rsi")==source,("source",hex(pc)))
                if source[0]=="stack":
                    check(source[1] in live,"expired source")
                check(offset not in live,"already live")
                live = live|{offset}
            else:
                check(offset in live,"double release")
                live = live-{offset}
            known = {k:v for k,v in known.items() if k in SAVED or
                     (isinstance(k,int) and k+8<=32)}
            count += 1
        else:
            known = transfer(i,known,frame,live)
        todo.extend((nxt,count,live,known) for nxt in edges[pc])
    check(stop in incoming,"missing return")
    if events==CHAIN:
        check(not incoming[stop][1],"live object at epilogue")
        sequence(data,stop,"mov rax, rbx","add rsp, 0x3b8","pop rbx","pop r12","pop r13",
                 "pop r14","pop r15","pop rbp","ret")
    return dict(frame=frame,positions=len(incoming)-1,
                events=[dict(call=hex(pc),destination=[off,off+WIDTH],source=list(src) if src else None)
                        for pc,off,src in events])


def caller_frames(data):
    return {"0x187dd60":stack(data,0x187DD60,0x187E421,0x3B8,0x187E3F2,CHAIN),
            "0x2352d30":stack(data,0x2352D30,0x2353AF7,0x1C8,0x2352D5B,FIRST)}


def through(data,start,end,*ops):
    check(sequence(data,start,*ops)==end,("instruction gap",hex(start),hex(end)))


def reserve(data):
    # Reuse the original verification of both new[] calls, their actual
    # PLT symbols, both relocated release slots and the inline skip of
    # delete[]. The new arrays cannot alias either live input or each other.
    layout = ownership(data)
    through(data,COPY,0xA3E991,"push r15","push r14","push r12","push rbx","sub rsp, 0x18",
            "mov r15, rsi","mov rbx, rdi")
    # The previous checker covers A3E991..A3E9E6. The exact end is
    # important: an intervening instruction could alter a source operand.
    through(data,0xA3E9DF,0xA3EA28,"mov qword ptr [rdi + 0x88], rax","xorps xmm0, xmm0",
            "movups xmmword ptr [rdi + 0x90], xmm0","lea r12, [rip + 0x3d88bf9]",
            "mov qword ptr [rdi + 0xa0], r12","movabs rax, 0xffffffff00000001",
            "mov qword ptr [rdi + 0xa8], rax","mov byte ptr [rdi + 0xb0], 1",
            "mov edx, 0x186a0","mov ecx, 0xffffffff","xor r8d, r8d","call 0xa2acb0")
    # A source with the default name takes the equality branch, omitting
    # both virtual operations. For custom names require these callbacks
    # to keep the source and private destination vectors live and intact.
    through(data,0xA2ACB0,0xA2AD13,"push rbp","push r15","push r14","push r13","push r12",
            "push rbx","sub rsp, 0x48","mov ebx, r8d","mov r15d, ecx",
            "mov qword ptr [rsp + 0x30], rdx","mov r14, rsi","mov rbp, rdi",
            "mov al, byte ptr [rsi + 0xb0]","mov byte ptr [rdi + 0xb0], al",
            "mov eax, dword ptr [rsi + 0xa8]","mov dword ptr [rdi + 0xa8], eax",
            "mov rdi, qword ptr [rsi + 0xa0]","cmp rdi, qword ptr [rbp + 0xa0]",
            "je 0xa2ad13","mov rax, qword ptr [rdi]","call qword ptr [rax + 8]",
            "mov r12, rax","mov rdi, qword ptr [rbp + 0xa0]","mov rax, qword ptr [rdi]",
            "call qword ptr [rax]","mov qword ptr [rbp + 0xa0], r12")
    through(data,0xA2AD13,0xA2AD53,"mov eax, dword ptr [r14 + 0xac]",
            "mov dword ptr [rbp + 0xac], eax","lea rax, [rbp + 8]",
            "mov qword ptr [rsp + 0x40], rax","mov dword ptr [rbp + 0x1c], 0",
            "mov r13d, dword ptr [r14 + 0x1c]","mov eax, dword ptr [rbp + 0x18]",
            "cmp eax, r13d","jge 0xa2ad77","cvtsi2ss xmm0, eax",
            "mulss xmm0, dword ptr [rip + 0x2dff2bc]","cvttss2si eax, xmm0",
            "cmp r13d, eax","cmovl r13d, eax")
    through(data,0xA2AD73,0xA2ADAE,"mov dword ptr [rbp + 0x18], r13d",
            "lea rax, [rbp + 0x30]","mov qword ptr [rsp + 0x38], rax",
            "mov dword ptr [rbp + 0x44], 0","mov r12d, dword ptr [r14 + 0x44]",
            "mov eax, dword ptr [rbp + 0x40]","cmp eax, r12d","jge 0xa2add8",
            "xorps xmm0, xmm0","cvtsi2ss xmm0, eax","mulss xmm0, dword ptr [rip + 0x2dff262]",
            "cvttss2si r13d, xmm0","cmp r12d, r13d","cmovge r13d, r12d")
    through(data,0xA2ADD4,0xA2ADF6,"mov dword ptr [rbp + 0x40], r13d","test r12d, r12d",
            "jle 0xa2afa8","mov rax, qword ptr [rip + 0x3d9c750]",
            "mov rcx, qword ptr [rsp + 0x30]","cmp rcx, 0x186a0","jne 0xa2ae68")
    # For the fresh object, each capacity starts at 4. The only multiply
    # performed during growth is exactly representable 4 * 1.5f = 6.
    for pc in (0xA2AD40,0xA2AD9A):
        op = next(DIS.disasm(data[pc:pc+15],pc))
        factor = struct.unpack_from("<f",data,op.address+op.size+op.disp)[0]
        check(factor==1.5,"growth factor")
    check(layout["inline"]==[[32,48],[72,136]],"fresh inline bounds")
    through(data,0xA2AE00,0xA2AE0D,"add r13, 0x10","cmp r12, r13","je 0xa2afa8")
    through(data,0xA2AE5F,0xA2AE68,"mov rax, qword ptr [rip + 0x3d9c6d2]","jmp 0xa2ae00")
    through(data,0xA2AFA8,0xA2AFB7,"add rsp, 0x48","pop rbx","pop r12","pop r13",
            "pop r14","pop r15","pop rbp","ret")
    # With no supplemental links, neither the subsequent helper nor a
    # callback can overwrite or rebind the newly constructed buffers.
    sequence(data,0xA3EA28,"cmp dword ptr [r15 + 0x9c], 0","jle 0xa3eaaa")
    sequence(data,0xA3EAAA,"add rsp, 0x18","pop rbx","pop r12","pop r14","pop r15","ret")
    # All normal paths out of DROP restore the argument from r14, even
    # when the registry contains an entry and the erase helper runs.
    through(data,DROP,0xEA1BF3,"push r15","push r14","push rbx","mov r14, rdi",
            "lea rax, [rip + 0x36a0a21]","mov qword ptr [rdi], rax",
            "mov r15, qword ptr [rip + 0x3c38ecf]","test r15, r15","je 0xea1be6",
            "mov edx, dword ptr [r15 + 0x14]","test edx, edx","jg 0xea1c0d",
            "mov rdi, r14","pop rbx","pop r14","pop r15","jmp 0xa25610")
    through(data,0xEA1C00,0xEA1C2D,"lea rax, [rbx + 1]","mov rdx, rbx","cmp rax, 1",
            "jbe 0xea1be6","lea rbx, [rdx - 1]","mov rax, qword ptr [r15 + 8]",
            "mov ecx, ebx","mov rax, qword ptr [rax + rcx*8]","cmp qword ptr [rax], r14",
            "jne 0xea1c00","lea esi, [rdx - 1]","mov rdi, r15","call 0xea5390","jmp 0xea1c00")
    return layout


def verify(stock,product):
    frames = caller_frames(stock)
    check(caller_frames(product)==frames,"different argument provenance")
    layout = reserve(stock)
    check(reserve(product)==layout,"different constructor or allocation")
    callers(stock,False)
    callers(product,True)
    sequence(stock,0xA2ADF6,"shl r12, 4","xor r13d, r13d","jmp 0xa2ae0d")
    group(product)
    through(product,0x5910B52,0x5910B9E,"nop word ptr cs:[rax + rax]","nop dword ptr [rax]",
            "movsxd rsi, dword ptr [rdi + r13 + 8]","imul rcx, rsi, 0xb0",
            "cmp dword ptr [rax + rcx + 0x9c], 0","je 0xa2ae0d",
            "movups xmm0, xmmword ptr [rdi + r13]","mov dword ptr [r8 + rdx*4], esi",
            "inc edx","mov dword ptr [rbp + 0x1c], edx","movups xmmword ptr [r9 + r13], xmm0",
            "mov dword ptr [rbp + 0x44], edx","add r13, 0x10","cmp r13, r12",
            "jne 0x5910b60","jmp 0xa2afa8")
    sequence(product,0x5910B9E,"shl r12, 4","jmp 0xa2ae0d")
    tail = scalar(stock,product,"copy")
    # The two signed capacity comparisons give cap=4 up to n=4,
    # max(n,6) otherwise. A single iteration emits at most one element
    # of each vector. At step i <= n therefore each length is <= i and
    # its next write fits for i < n. A group consumes four and emits at
    # most four. Zero-extension before scaling bounds all byte counts.
    limit = (1<<31)-1
    return dict(stock=sha(stock),v9=sha(product),frames=frames,layout=layout,
                constructor=hex(COPY),copy="0xa2acb0",default_name="0x47c75f0",
                virtual_name_calls=["0xa2acfa","0xa2ad0a"],scalar=tail,
                allocation=dict(key_call="0xa2ad5b",row_call="0xa2adb5",
                                max_count=limit,max_key_bytes=4*limit,max_row_bytes=16*limit,
                                inline_capacity=4,grown_capacity="max(n,6)"),
                assumptions=[
                    "Live caller inputs and their backing storage precede the private stack frame.",
                    "Paired nonnegative signed lengths, valid extents and nonwrapping addresses.",
                    "Successful new[] allocations remain distinct while live. SysV callees and valid destructors.",
                    "Ordinary returns, valid independent lookup table, no racing accesses.",
                    "Name, supplemental link and registry operations preserve private vectors and spills."],
                no_link_exit="0xa3eaaa",release_chain=["0xea1bc0","0xa25610"],
                scope="Fresh destination headers and payloads in the six listed copy-constructor "
                      "calls only. No claim for a pooled or arbitrary borrowed destination.")
