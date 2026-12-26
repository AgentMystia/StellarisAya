"""Order the interactive and date-matched console routes with respect to a day.

The edit observer stores one string. Its member-function dispatch is not
the parser call. The date-matched route has its own parser call inside the
turn. Both use synchronous calls, with no premise about how long any day,
input callback or task takes. This is not a bound on other parser entries.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

if __package__:
    from . import command_order as co
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import command_order as co

check,expect,graph,reach = co.check,co.expect,co.graph,co.reach
KEY,OBSERVE,CONSOLE = 0x365BF30,0x3452F80,0x5518288
DATE,TURN,DAY = 0x14521F0,0xB99610,0xB99C5E
QUEUE = 0x3454DD0


def mandatory(edges,start,stop,*points):
    check(stop in reach(start,edges),"missing route")
    for point in points:
        check(stop not in reach(start,{k:v for k,v in edges.items() if k!=point}),
              ("bypass",hex(point)))


def edit(data,elf):
    """CEditBox secondary address point and CConsole's text observer."""
    slots = {0x47A6930:0x35ED7B0,0x47A6958:KEY,0x4794D48:0x3455220,
             0x47A6918:0x47A6A00,0x47A6A08:0x3B07788,
             0x4794D20:0x4794D80,0x4794D88:0x3AEC62B}
    rel = [(a,b,c) for a,b,c in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
           if a in slots or c in (DATE,QUEUE)]
    check(sorted(rel)==sorted((p,8,t) for p,t in slots.items()),"edit dispatch")
    for p,text in ((0x3B07788,b"8CEditBox"),(0x3AEC62B,b"23CTextBufferObserverGlueI8CConsoleE"),
                   (0x3AEC579,b"console_wnd"),(0x3AEC585,b"console_edit")):
        check(data[p:p+len(text)+1]==text+b"\0","console type")
    expect(data,0x35EAB54,"mov rbx, rdi")
    expect(data,0x35EAC14,"lea rbp, [rip + 0x11bbd05]","mov qword ptr [rbx + 0xd8], rbp")
    expect(data,0x34517F0,"call 0x3452840","lea rax, [rip + 0x20c6a8c]","mov rax, qword ptr [rax]")
    expect(data,0x3452840,"push r14","push rbx","push rax","mov edi, 0x150",
           "call 0x801f30","mov rbx, rax","mov rdi, rax","call 0x34528a0",
           "mov qword ptr [rip + 0x20c5a28], rbx")
    expect(data,0x34528B1,"mov r12, rdi","lea rax, [rip + 0x13421b5]",
           "mov qword ptr [rdi], rax","lea rbp, [rdi + 0x28]","mov dword ptr [rdi + 8], 0",
           "mov qword ptr [rdi + 0x10], 0","mov qword ptr [rdi + 0x18], rbp",
           "mov qword ptr [rdi + 0x20], 0")
    expect(data,0x345292A,"lea rax, [rip + 0x13423f7]","mov qword ptr [rdi + 0x98], rax",
           "mov qword ptr [rdi + 0xa0], rdi","movups xmmword ptr [rdi + 0xa8], xmm0",
           "movups xmmword ptr [rdi + 0xb8], xmm0","lea rax, [rip + 0x62c]",
           "mov qword ptr [rdi + 0xc8], rax","mov byte ptr [rdi + 0x148], 0",
           "movups xmmword ptr [rdi + 0xd0], xmm0")
    expect(data,0x3452997,"lea rsi, [rip + 0x699bdb]","lea rdi, [rsp + 0x60]",
           "mov qword ptr [rsp + 0x28], rbp","call 0x34b0220","mov rax, qword ptr [rbx]",
           "lea rsi, [rsp + 0x60]","mov rdi, rbx","call qword ptr [rax + 0x48]",
           "mov rbx, rax","mov qword ptr [r12 + 0x138], rax")
    expect(data,0x34529F6,"lea rsi, [rip + 0x699b88]","lea rdi, [rsp + 0x60]",
           "call 0x34b0220","mov rax, qword ptr [rbx]","lea rsi, [rsp + 0x60]",
           "mov rdi, rbx","call qword ptr [rax + 0xf8]","mov qword ptr [r12 + 0x140], rax")
    expect(data,0x3452A85,"lea rbx, [r12 + 0x98]")
    expect(data,0x3452AB5,"mov rdi, qword ptr [r12 + 0x140]","mov rax, qword ptr [rdi + 0xd8]",
           "add rdi, 0xd8","mov rsi, rbx","call qword ptr [rax + 0x10]")
    code,g,prev = graph(data,0x34528A0,0x3452F7C)
    mandatory(g,0x34528A0,0x3452D55,0x3452954,0x3452A18,0x3452A85,0x3452ACE)
    co.unique_path(code,prev,0x34528A0,0x34529C6)
    expect(data,0x34528F4,"xorps xmm0, xmm0")
    for pc in reach(0x34528A0,g)&reach(0x3452ACE,prev):
        ins = co.decode(data,pc)
        check(pc==0x34528B1 or not co.writes(ins,"r12"),"console identity")
        if pc>0x3452A85:
            check(not co.writes(ins,"rbx"),"observer identity")
        if 0x34528F4<pc<0x3452962:
            check(ins.mnemonic!="call" and not co.writes(ins,"xmm0"),"observer adjustment")
    # A duplicate registration returns only upon finding this listener.
    # A fresh node appends to the tail or replaces the null head.
    expect(data,0x35ED7B8,"mov rbx, rsi","mov r14, rdi","mov rax, qword ptr [rdi + 0x10]",
           "test rax, rax","je 0x35ed7de","nop word ptr [rax + rax]",
           "cmp qword ptr [rax], rbx","je 0x35ed82e","mov rax, qword ptr [rax + 0x10]",
           "test rax, rax","jne 0x35ed7d0","lea r15, [r14 + 0x10]",
           "cmp byte ptr [r14 + 0x30], 0","je 0x35ed7f0","add dword ptr [rip + 0x2012708], 1",
           "mov r12, qword ptr [r14 + 0x18]","mov edi, 0x20","call 0x801f30",
           "mov qword ptr [rax], rbx","mov qword ptr [rax + 8], r12",
           "mov qword ptr [rax + 0x10], 0","mov byte ptr [rax + 0x18], 0",
           "mov qword ptr [r14 + 0x18], rax","mov ecx, dword ptr [r14 + 0x20]",
           "lea edx, [rcx + 1]","mov dword ptr [r14 + 0x20], edx","add r12, 0x10",
           "test ecx, ecx","cmove r12, r15","mov qword ptr [r12], rax")
    return {hex(p):hex(slots[p]) for p in (0x47A6930,0x47A6958,0x4794D48)}


def enter(data):
    # Event (13,0,0) satisfies the valid-key predicate, fails both key 8
    # comparisons and matches key 13. Assume no composition string and
    # a false +d8 mode flag after the synchronous edit update.
    check([struct.unpack_from("<I",data,p)[0] for p in (0x3AFE9AC,0x3AFE9D8)]==[8,13],"key values")
    expect(data,0x353D410,"cmp dword ptr [rdi], 0","setne cl","cmp dword ptr [rdi + 4], -1",
           "setne al","and al, cl","ret")
    expect(data,0x353D3E0,"mov ecx, dword ptr [rdi]","xor eax, eax","test ecx, ecx",
           "je 0x353d404","mov edi, dword ptr [rdi + 4]","cmp edi, -1","je 0x353d404",
           "cmp edx, -1","sete al","cmp edi, edx","sete dl","or dl, al",
           "cmp ecx, esi","sete al","and al, dl","ret")
    expect(data,KEY,"push rbp","push r15","push r14","push rbx","sub rsp, 0x28",
           "mov rbx, rsi","mov r14, rdi","mov rdi, rsi","call 0x353d410","test al, al",
           "je 0x365bfad","mov r15d, dword ptr [rbx + 8]","lea rax, [rip + 0x4a2a55]",
           "mov ebp, dword ptr [rax]","mov rdi, rbx","mov esi, ebp","mov edx, 1",
           "call 0x353d3e0","test al, al","je 0x365bfc0")
    expect(data,0x365BFC0,"mov rdi, rbx","mov esi, ebp","mov edx, 0xffffffff",
           "call 0x353d3e0","test al, al","je 0x365bff3")
    expect(data,0x365BFF3,"lea rax, [rip + 0x4a29de]","mov esi, dword ptr [rax]",
           "mov rdi, rbx","xor edx, edx","call 0x353d3e0","test al, al","je 0x365c0bf",
           "mov bpl, 1","test r15d, r15d","jne 0x365bfaf","mov eax, dword ptr [r14 + 0x7c]",
           "mov dword ptr [r14 + 0x96], eax","mov rdi, r14","call 0x365c8c0",
           "mov byte ptr [r14 + 0x94], 0","cmp qword ptr [r14 + 0x60], 0","jne 0x365bfaf",
           "cmp byte ptr [r14 + 0xd8], 0","je 0x365c079")
    expect(data,0x365C079,"mov rbx, qword ptr [r14 + 0x10]","test rbx, rbx","je 0x365bfaf",
           "mov rdi, qword ptr [rbx]","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x20]",
           "mov rbx, qword ptr [rbx + 0x10]","test rbx, rbx","jne 0x365c086")
    # +98+30 = +c8 points to the even, non-virtual member function.
    # The adjustment at +d0 is zero, and +a0 contains the console.
    expect(data,0x3455220,"mov rcx, qword ptr [rdi + 0x30]","test rcx, rcx","je 0x3455243",
           "mov rax, rdi","mov rdi, qword ptr [rdi + 8]","add rdi, qword ptr [rax + 0x38]",
           "test cl, 1","je 0x3455241")
    expect(data,0x3455241,"jmp rcx")


def pending(data):
    expect(data,OBSERVE,"push r15","push r14","push rbx","sub rsp, 0x60",
           "cmp qword ptr [rdi + 0x20], 0","jne 0x3453051","mov rbx, rdi",
           "mov esi, 0xd8","add rsi, qword ptr [rdi + 0x140]","lea r14, [rsp + 0x30]",
           "mov rdi, r14","call 0x365bea0","mov rdi, r14","call 0x34b2dc0")
    expect(data,0x3453007,"mov r14, qword ptr [rsp + 0x40]","mov r15, qword ptr [rbx + 0x20]",
           "add rbx, 8","mov rdi, r14","call 0x8016f0","mov rdi, rbx",
           "xor esi, esi","mov rdx, r15","mov rcx, r14","mov r8, rax","call 0x973e80")
    expect(data,0x3453051,"add rsp, 0x60","pop rbx","pop r14","pop r15","ret")
    c,g,h = graph(data,OBSERVE,0x34530D5)
    mandatory(g,0x3452F94,0x345305A,0x3453007,0x345302A)
    check(0x345302A not in reach(0x345302F,g),"repeated pending write")
    calls = [c[k] for k in sorted(reach(OBSERVE,g)&reach(0x345305A,h)) if c[k].startswith("call")]
    check(calls==["call "+hex(p) for p in (0x365BEA0,0x34B2DC0,0x34B0220,0x365BDF0,0x35EC110,
          0x34A1470,0x8016F0,0x973E80,0x34A1470)],"observer directly executes command")
    # Replacing the entire previous length L sets length to N-L+L.
    expect(data,0x973E8B,"mov r15, rcx","mov rbx, rdx","mov rax, qword ptr [rdi + 0x18]",
           "mov rcx, rdx","sub rcx, rax","movabs rdx, 0x7fffffffffffffff","add rdx, rcx",
           "cmp rdx, r8","jb 0x97407e","mov r12, r8","mov r13, rdi","mov r14, r8",
           "sub r14, rbx","add r14, rax")
    writes = []
    for ins in co.DIS.disasm(data[0x973EC0:0x97407E],0x973EC0):
        if ins.mnemonic.startswith("j"):
            dest = int(ins.op_str,16)
            check(0x973EC0<=dest<=0x974054 or dest==0x974073,"length bypass")
        if any(co.writes(ins,r) for r in ("r13","r14")):
            writes.append(ins.address)
        if ins.mnemonic=="ret":
            check(ins.address==0x974072,"uncommitted length")
    check(writes==[0x97406B,0x97406D],"replacement length")
    expect(data,0x974054,"mov qword ptr [r13 + 0x18], r14","mov rax, qword ptr [r13 + 0x10]",
           "mov byte ptr [rax + r14], 0","mov rax, r13","add rsp, 8",
           "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    expect(data,0x34B3730,"mov qword ptr [rdi + 0x18], 0","mov rax, qword ptr [rdi + 0x10]",
           "mov byte ptr [rax], 0","ret")
    co.pump_gate(data)
    return dict(event=[13,0,0],observer=hex(OBSERVE),slot="console + 8",length_offset=32,
                replace="0x345302a",consume="0x3454ddf",reset="0x34b3730")


def dates(data,end):
    # The date helper is optional. Whenever both calls occur in a
    # single turn, no path from the day can run the helper afterwards.
    expect(data,0xB9979E,"lea rdi, [rbx + 0x9b8]","lea r14, [rbx + 0xc0]",
           "mov rsi, r14","call 0x14521f0")
    expect(data,DAY,"call 0xb9c3f0")
    for root,early,late in ((TURN,0xB997AF,DAY),(co.APP,co.UPDATE,co.DISPATCH)):
        c,g,h = graph(data,root,end(root))
        check(early in reach(root,g) and late in reach(early,g) and early not in reach(late,g),
              "inverted turn order")
        check({p for p in c if c[p] in (c[early],c[late])}=={early,late},"extra turn entry")
    c,g,h = graph(data,DATE,end(DATE))
    expect(data,0x1452201,"mov rbx, rsi","mov qword ptr [rsp + 8], rdi")
    expect(data,0x1452265,"mov qword ptr [rsp + 0x168], rbx")
    expect(data,0x1452748,"mov rbx, qword ptr [rsp + 0x168]")
    co.unique_path(c,h,DATE,0x1452201)
    # A matching command temporarily uses RBX as a scratch register.
    # Prove that even the next comparison reloads the date pointer.
    live = reach(0x1452201,g)&reach(0x14522D0,h)
    work,seen = [(0x1452201,False,False)],set()
    while work:
        pc,reg,slot = work.pop()
        if pc not in live or (pc,reg,slot) in seen:
            continue
        seen.add((pc,reg,slot))
        ins = co.decode(data,pc)
        if pc==0x14522D0:
            check(reg,"lost date pointer")
        check(ins.mnemonic=="call" or not co.writes(ins,"rsp"),"date frame drift")
        if pc==0x1452201:
            reg = True
        elif pc==0x1452748:
            reg = slot
        elif co.writes(ins,"rbx"):
            reg = False
        if co.direct_writes(ins,co.X86_REG_RSP,0x168,0x170):
            slot = pc==0x1452265 and reg
        work.extend((q,reg,slot) for q in g[pc])
    expect(data,0x14522B5,"mov rax, qword ptr [rsp + 8]","mov r13, qword ptr [rax + 0x10]",
           "lea eax, [rdx - 1]","cdqe","imul r15, rax, 0x38","lea rsi, [r15 + r13]",
           "mov eax, dword ptr [r13 + r15]","cmp dword ptr [rbx], eax","jl 0x1452236",
           "jne 0x145229e")
    expect(data,0x1452280,"lea rax, [rip + 0x40c6001]","mov rdi, qword ptr [rax]",
           "mov rsi, r12","call 0x3454870")
    co.unique_path(c,h,0x14522B5,0x14522DA)
    # Include all iterations, even a changed queue after command return.
    for start in (DATE,0x1452292):
        mandatory(g,start,0x145228D,0x14522B5,0x14522DA,0x1452280)
    check(h[0x14522B5]=={0x1452275,0x14522B3},"entry checks")
    expect(data,0x1452248,"mov rax, qword ptr [rsp + 8]","mov edx, dword ptr [rax + 0x1c]",
           "test edx, edx","je 0x1452236")
    expect(data,0x14522A9,"mov rax, qword ptr [rsp + 8]","mov edx, dword ptr [rax + 0x1c]",
           "test edx, edx","je 0x1452236")
    return dict(turn=hex(TURN),dated_call="0xb997af",comparison="0x14522d0",
                parser="0x145228d",daily=hex(DAY),app_update=hex(co.UPDATE),
                after_update=hex(co.DISPATCH))


def clear(data,end):
    """Identify entry conditions and order without assuming an effective write."""
    outer,inner = 0xD50390,0xD4F320
    c,g,h = graph(data,outer,end(outer))
    expect(data,0xD503A1,"cmp dword ptr [rdi + 0x1c], esi","je 0xd5070f")
    expect(data,0xD5070F,"add rsp, 0x1a8","pop rbx","pop r12","pop r13","pop r14",
           "pop r15","pop rbp","ret")
    co.unique_path(c,h,outer,0xD503A4)
    mandatory(g,0xD503AA,0xD50720,0xD503E9,0xD50569,0xD50580)
    expect(data,0xD503E9,"mov dword ptr [r15 + 0x1c], ebp")
    expect(data,0xD50569,"cmp byte ptr [rdx + 4], 0xff","jne 0xd50579",
           "mov rdi, r15","mov esi, ebp","call 0xd4f320")
    check(h[0xD50579]=={0xD50574,0xD5056D} and 0xD50569 not in reach(0xD50579,g),
          "unexpected repeat")
    c,g,h = graph(data,inner,end(inner))
    expect(data,0xD4F3EC,"cmp byte ptr [rdi + 4], 0xff","jne 0xd4f622","jmp 0xd4f407",
           "mov rbx, qword ptr [rsp + 8]","cmp byte ptr [rdi + 4], 0xff","jne 0xd4f622")
    expect(data,0xD4F622,"add rsp, 0x1b8","pop rbx","pop r12","pop r13","pop r14",
           "pop r15","pop rbp","ret")
    check(h[0xD4F407]=={0xD4F401,0xD4F3F6},"unguarded reveal")
    mandatory(g,inner,0xD4F4F6,0xD4F407)
    mandatory(g,0xD4F407,0xD4F633,0xD4F4F6)
    check(0xD4F407 not in reach(0xD4F4F6,g),"second reveal")
    for entry in (outer,inner):
        pc = co.order.CLEAR[entry]
        expect(data,pc-7,f"mov rax, qword ptr [rip + {0x47C7538-pc:#x}]",
               "and dword ptr [rax + 0x19b18], 0xfffffffb",
               "and byte ptr [rax + 0x19bc8], 0xfb","and byte ptr [rax + 0x19c78], 0xfb")
        c,g,h = graph(data,entry,end(entry))
        co.unique_path(c,h,pc-7,pc+21)
    return dict(same_id_bypass="0xd503a4",inner_if_accepted="0xd4f4f6",
                after_id_change="0xd50580",rows=[597,598,599])


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(co.patch.unwind.index(elf))
    addr,info = co.patch.unwind._info(elf)
    def end(pc):
        frame = info._parse_entry_at(idx[pc]-addr)
        check(frame["initial_location"]==pc,"frame start")
        return pc+frame["address_range"]
    slots = edit(data,elf)
    enter(data)
    observed = pending(data)
    timing = dates(data,end)
    clears = clear(data,end)
    direct = co.order.direct_inputs(elf,(DATE,QUEUE))
    check(direct=={DATE:["0xb997af"],QUEUE:["0x3451c4c"]},"additional direct console route")
    # Reuse the actual parser adapter and tick bindings. The dated and
    # pending paths converge at the parser, not at their submission code.
    co.update_route(data,elf,end)
    commands = co.bindings(data,elf,end)
    return dict(listener=slots,interactive=observed,dated=timing,clear=clears,
                commands={name:row["call"] for name,row in commands.items()})


def verify(stock,product):
    original = inspect(stock)
    check(original==inspect(product),"console ordering mismatch")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **original,scope="One ordinary UI thread and turn. Stable registered CEditBox "
                "and console observer, valid text and list, normal synchronous returns. No "
                "reentrant parser or other writers to the pending string. Other command routes, "
                "independent tasks, and actual row contents at each clear are not constrained.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
