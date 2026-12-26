"""Separate the application initialization call from the ordinary frame loop.

Scope is the outer, synchronous route from the ELF entry. Do not infer
anything about work performed inside the initializer, including callbacks
that pump their own events. The game and map-editor roots are distinct.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone.x86_const import X86_OP_MEM, X86_REG_RSP, X86_REG_RBX, X86_REG_R15
from elftools.elf.elffile import ELFFile

if __package__:
    from . import command_order as co
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import command_order as co

expect,check,reach = co.expect,co.check,co.reach
MAIN,START,EDITOR = 0x968C50,0x96D780,0x356A630
CTOR,INIT,LOOP,PUMP = 0x9F6C00,0x9F85C0,0x2EB6960,0x2EB6090
CREATE,CALL,RUN = 0x97056A,0x9707A1,0x972085
FRONT,LAUNCH = 0x171AA10,0x171C630
TARGETS = {MAIN,START,EDITOR,CTOR,INIT,LOOP,PUMP,FRONT,LAUNCH}
SLOTS = {0x44ECEC0:INIT,0x44ECED0:0x9FE8A0,0x44ECED8:0x9F8270,
         0x479CCC8:0x356E210,0x479D050:0x2F0E7E0,0x44E9C60:0x979140,
         0x45B5DA0:0xB81A30,0x45B5E58:FRONT}


def entry(data,elf):
    check(elf.header["e_entry"]==0x968B60,"ELF entry")
    expect(data,0x968B60,"endbr64","xor ebp, ebp","mov r9, rdx","pop rsi","mov rdx, rsp",
           "and rsp, 0xfffffffffffffff0","push rax","push rsp","xor r8d, r8d","xor ecx, ecx",
           "lea rdi, [rip + 0xd1]","call qword ptr [rip + 0x3e5d093]","hlt")
    expect(data,MAIN,"push rbp","push rbx","push rax","mov rbx, rsi","mov ebp, edi",
           "call 0x35058f0","mov edi, ebp","mov rsi, rbx","call 0x3497ed0",
           "call 0x2f156f0","call 0x2f02290","xor edi, edi","mov esi, ebp","mov rdx, rbx",
           "call 0x344f080","mov edi, ebp","mov rsi, rbx","call 0x96d780",
           "mov ebx, eax","call 0x3498320","call 0x2f15780","mov eax, ebx","add rsp, 8",
           "pop rbx","pop rbp","ret")
    symbols = {0x47C5C18:(6,"__libc_start_main"),0x47C6F98:(7,"_Znwm"),0x47C71B8:(7,"exit")}
    for pc,slot in ((0x801F30,0x47C6F98),(0x802370,0x47C71B8)):
        expect(data,pc,f"jmp qword ptr [rip + {slot-pc-6:#x}]")
    tables = SLOTS.copy()
    for point,info,name,text in (
            (0x44ECE80,0x44ECF58,0x3859C00,"16CGameApplication"),
            (0x479CC88,0x479CD00,0x3B01490,"15CMapApplication"),
            (0x479D010,0x479D068,0x3B01A70,"15CEditorSettings"),
            (0x44E9C20,0x44E9E18,0x382BF9A,"9CSettings"),
            (0x45B5D40,0x45B5E80,0x3916AD0,"14CFrontEndIdler")):
        check(data[name:name+len(text)+1]==text.encode()+b"\0","receiver RTTI")
        tables[point-8],tables[info+8] = info,name
    for section in (".rela.dyn",".rela.plt"):
        rel = elf.get_section_by_name(section)
        syms = elf.get_section(rel["sh_link"])
        for address,kind,value in struct.iter_unpack("<QQq",rel.data()):
            if address in symbols:
                check((kind&0xffffffff,syms.get_symbol(kind>>32).name)==symbols.pop(address)
                      and value==0,"startup import")
            elif address in tables or value in TARGETS:
                check(address in tables and kind==8 and value==tables.pop(address),"startup binding")
    check(not symbols and not tables,"incomplete startup binding")


def inventory(elf):
    # Syntactic direct references, including short branches and RIP LEAs.
    # This does not bound arbitrary callbacks through the same vtable.
    refs = []
    for s in elf.iter_segments():
        if s["p_type"]=="PT_LOAD" and s["p_flags"]&1:
            check(s["p_offset"]==s["p_vaddr"],"code mapping")
            refs.extend(co.order.transfers(s.data(),s["p_vaddr"],TARGETS))
    expected = [(0x968B79,MAIN,"lea"),(0x968C82,START,"e8"),(0x96DAB7,EDITOR,"e8"),
                (CREATE,CTOR,"e8"),(RUN,LOOP,"e8"),(0x356C95C,LOOP,"e8"),
                (0x2EB698D,PUMP,"e8"),(0x9FEA8F,PUMP,"e9"),(0x9FFCBF,PUMP,"e9"),
                (0xB86BC4,PUMP,"e8"),(0x171C159,LAUNCH,"e8"),(0x171E4D6,LAUNCH,"e8"),
                (0x20D7812,LAUNCH,"e8")]
    check(sorted(refs)==sorted(expected),"unreviewed application entry")
    return [[hex(pc),hex(target),op] for pc,target,op in sorted(refs)]


def dominates(g,root,goal,*required):
    check(goal in reach(root,g),("no ordinary path",hex(goal)))
    for point in required:
        check(goal not in reach(root,{k:v for k,v in g.items() if k!=point}),
              ("order bypass",hex(point)))


def constructors(data,end):
    for start,save,pc,register,base,point in (
            (CTOR,0x9F6C14,0x9F6CA4,"r15",X86_REG_R15,0x44ECE80),
            (0x356DAB0,0x356DACD,0x356DB54,"rbx",X86_REG_RBX,0x479CC88)):
        code,g,h = co.graph(data,start,end(start))
        ret, = [p for p in reach(start,g) if code[p]=="ret"]
        expect(data,save,f"mov {register}, rdi")
        expect(data,pc,f"lea rax, [rip + {point-pc-7:#x}]",f"mov qword ptr [{register}], rax")
        dominates(g,start,ret,save,pc,pc+7)
        check(h[pc+7]=={pc},"skipped address point")
        scope = reach(start,g)&reach(ret,h)
        check({p for p in scope if p<=pc and co.writes(co.decode(data,p),register)}=={save},
              "constructor receiver")
        check({p for p in scope if co.direct_writes(co.decode(data,p),base,0,8)}=={pc+7},
              "replaced address point")


def stack(data,g,h):
    """Keep the receiver in the same live slot, including outgoing pushes."""
    scope = reach(0x970562,g)&reach(RUN,h)
    todo,depth = [(0x970562,0)],{}
    references = []
    while todo:
        pc,delta = todo.pop()
        if pc not in scope:
            continue
        if pc in depth:
            check(depth[pc]==delta,"inconsistent stack join")
            continue
        depth[pc] = delta
        ins = co.decode(data,pc)
        for op in ins.operands:
            if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RSP or ins.mnemonic=="nop":
                continue
            check(not op.mem.index and not op.mem.segment,"unknown frame alias")
            offset = op.mem.disp+delta
            if ins.mnemonic=="lea":
                check(not 0x28<=offset<0x30,"escaped receiver address")
                if offset<0x30:
                    check(pc==0x970703 and offset==0x23,"adjacent address")
            elif offset<0x30 and offset+op.size>0x28:
                check(ins.mnemonic=="mov" and offset==0x28 and op.size==8 and
                      (pc==0x970562 or ins.op_str.split(", ")[0] in ("rdi","rsi","rcx")),
                      "corrupted receiver slot")
                references.append(pc)
        if ins.mnemonic!="call" and co.writes(ins,"rsp"):
            op = ins.mnemonic+" "+ins.op_str
            check(op in ("sub rsp, 8","push rbx","push 0","add rsp, 0x10"),"stack change")
            delta += 16 if op.startswith("add") else -8
            check(-16<=delta<=0,"stack overlaps receiver")
        todo.extend((q,delta) for q in g[pc])
    check(depth[CALL]==depth[RUN]==0,"stack displacement")
    # The sole lower adjacent pointer is a single output byte. Verify its
    # spill, reload and store in the receiving helper.
    expect(data,0x970703,"lea rsi, [rsp + 0x2b]","lea rdx, [rsp + 0x40]",
           "lea rcx, [rsp + 0x4c0]","lea r8, [rsp + 0x5d0]","lea r9, [rsp + 0x5a0]",
           "push rbx","call 0x969150","add rsp, 0x10","movzx esi, byte ptr [rsp + 0x23]")
    expect(data,0x969170,"mov qword ptr [rsp + 0x48], rsi")
    expect(data,0x9693A0,"mov rax, qword ptr [rsp + 0x48]","mov byte ptr [rax], 1")
    return dict(instructions=len(depth),accesses=sorted(map(hex,references)))


def order(data,end):
    c,g,h = co.graph(data,START,end(START))
    expect(data,0x970550,"mov edi, 0x5e8","call 0x801f30","lea rsi, [rsp + 0x420]",
           "mov qword ptr [rsp + 0x28], rax","mov rdi, rax","call 0x9f6c00")
    expect(data,0x970792,"mov rdi, qword ptr [rsp + 0x28]","mov byte ptr [rdi + 0xc6], 0",
           "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x40]")
    expect(data,0x972080,"mov rdi, qword ptr [rsp + 0x28]","call 0x2eb6960")
    for a,b in ((0x970550,CREATE),(0x970792,CALL),(0x972080,RUN)):
        co.unique_path(c,h,a,b)
    dominates(g,START,CALL,0x970550,CREATE)
    dominates(g,START,RUN,0x96D8B8,CALL,CALL+3)
    check({p for p in reach(START,g) if c[p].startswith("call ") and
           c[p].endswith(" + 0x40]")}=={CALL},"additional outer slot call")
    for point in (CREATE,CALL,RUN,0x96DAB7):
        check(point not in reach(point+co.decode(data,point).size,g),"repeated application stage")
    check(not reach(0x96DAB7,g)&{CREATE,CALL,RUN} and
          0x96DAB7 not in reach(CREATE,g),"both application modes")
    return stack(data,g,h)


def editor(data,end):
    expect(data,0x96DAB7,"call 0x356a630")
    c,g,h = co.graph(data,EDITOR,end(EDITOR))
    dominates(g,EDITOR,0x356C95C,0x356C510,0x356C515,0x356C5F4,0x356C789)
    expect(data,0x356C50B,"mov edi, 0x4e0","call 0x801f30","mov r15, rax")
    expect(data,0x356C5E9,"mov rdi, r15","mov rcx, qword ptr [rsp + 0x4a0]","call 0x356dab0")
    expect(data,0x356C783,"mov rax, qword ptr [r15]","mov rdi, r15","call qword ptr [rax + 0x40]")
    expect(data,0x356C959,"mov rdi, r15","call 0x2eb6960")
    scope = reach(0x356C515,g)&reach(0x356C95C,h)
    check({p for p in scope if co.writes(co.decode(data,p),"r15")}=={0x356C515},
          "alternative receiver")
    # The other +40 call happens before this allocation on CEditorSettings.
    expect(data,0x356C1D3,"call 0x357b9d0","mov rcx, qword ptr [rax]","mov rdi, rax",
           "call qword ptr [rcx + 0x40]")
    expect(data,0x357B9F5,"lea rax, [rip + 0x1221614]","mov qword ptr [rbx], rax")
    expect(data,0x357BA33,"mov qword ptr [rip + 0x1fa260e], rbx","mov rax, rbx")
    check(0x356C1DE not in reach(0x356C515,g),"late settings dispatch")


def frames(data,end):
    # The only backward edge returns to the frame tick, not to startup.
    # At shutdown the imported exit terminates this normal route.
    expect(data,LOOP,"push rbx","mov rbx, rdi","mov rax, qword ptr [rdi]",
           "call qword ptr [rax + 0x50]","mov al, byte ptr [rbx + 0xc3]",
           "or al, byte ptr [rbx + 0x3f8]","jne 0x2eb69a1","nop dword ptr [rax + rax]",
           "call 0x353e9d0","mov rdi, rbx","mov esi, 1","call 0x2eb6090",
           "movzx eax, byte ptr [rbx + 0xc3]","or al, byte ptr [rbx + 0x3f8]",
           "je 0x2eb6980","mov rax, qword ptr [rbx]","mov rdi, rbx",
           "call qword ptr [rax + 0x58]","call 0x3455870","call 0x34fed50",
           "mov rdi, qword ptr [rbx + 0x438]","call 0x2ec5450","call 0x36b0040",
           "xor edi, edi","call 0x802370")
    expect(data,0x9FE8A0,"ret")
    # The shutdown hook also has a virtual +40 call. Its receiver is the
    # dedicated CSettings singleton, not the application passed to +58.
    expect(data,0x96D8B8,"call 0x977c80")
    expect(data,0x977C84,"cmp qword ptr [rip + 0x3e73bac], 0","je 0x977c96")
    expect(data,0x977C96,"mov edi, 0xe68","call 0x801f30","mov rbx, rax","mov rdi, rax",
           "call 0x977210","mov rdi, qword ptr [rip + 0x3e73b86]","test rdi, rdi",
           "je 0x977cbd","mov rax, qword ptr [rdi]","call qword ptr [rax + 8]",
           "mov qword ptr [rip + 0x3e73b74], rbx")
    expect(data,0x97721E,"mov rbx, rdi","call 0x2f0db30","lea rax, [rip + 0x3b729f3]",
           "mov qword ptr [rbx], rax")
    expect(data,0x9F8275,"mov byte ptr [rdi + 0xc3], 1","call 0x9f59c0","call 0x977c60",
           "mov rcx, qword ptr [rax]","mov rdi, rax","call qword ptr [rcx + 0x40]")
    expect(data,0x977C60,"mov rax, qword ptr [rip + 0x3e73bd1]","ret")
    co.pump_gate(data)
    expect(data,0x2EB609B,"mov r14d, esi","mov rbx, rdi")
    expect(data,0x2EB61F5,"mov rdi, qword ptr [rbx + 8]","test rdi, rdi","je 0x2eb6208",
           "mov rax, qword ptr [rdi]","movzx esi, r14b","call qword ptr [rax + 0x60]")
    c,g,h = co.graph(data,PUMP,end(PUMP))
    co.unique_path(c,h,0x2EB61F5,0x2EB6205)
    scope = reach(PUMP,g)&reach(0x2EB6205,h)
    check({p for p in scope if co.writes(co.decode(data,p),"rbx")}=={0x2EB609E},"pump receiver")
    c,g,h = co.graph(data,co.APP,end(co.APP))
    expect(data,0xB822D0,"call 0x344f7a0","mov rax, qword ptr [r12]","mov rdi, r12",
           "mov esi, r15d","call qword ptr [rax + 0x118]")
    co.unique_path(c,h,0xB822C4,0xB822DF)
    scope = reach(co.APP,g)&reach(0xB822DF,h)
    check({p for p in scope if co.writes(co.decode(data,p),"r12")}=={0xB81A41},
          "idler identity")
    # Pending commands are gated on the frame flag, but +118 itself
    # still has a CFG path from the zero-flag continuation.
    check(0xB822DF in reach(0xB81A69,g),"zero update routing")
    c,g,h = co.graph(data,FRONT,end(FRONT))
    expect(data,0x171AA21,"mov r15, rdi")
    expect(data,0x171B5BC,"cmp byte ptr [r15 + 0x218], 0","jne 0x171c08e")
    expect(data,0x171B776,"lea rax, [rip + 0x30cfb90]","cmp byte ptr [rax], 0","je 0x171c068")
    expect(data,0x171C147,"lea rdx, [r15 + 0x250]","lea rsi, [rsp + 0xf0]",
           "mov rdi, r15","call 0x171c630")
    dominates(g,FRONT,0x171C159,0x171AA21,0x171B5BC,0x171B776,0x171C147)
    co.unique_path(c,h,0x171C147,0x171C159)
    check(0x171C159 not in reach(0x171C15E,g) and 0x171C159 not in reach(0x171C068,g)
          and 0x171C159 not in reach(0x171C08E,g),"reader guard bypass")
    scope = reach(FRONT,g)&reach(0x171C159,h)
    check({p for p in scope if co.writes(co.decode(data,p),"r15")}=={0x171AA21},
          "frontend receiver")
    return dict(loop_call=hex(RUN),tick="0x2eb698d",idler="0x2eb6205",frontend="0xb822df",
                shutdown_settings_slot="0x9f828c",shutdown_settings_target="0x979140",
                load="0x171c159",requires_zero="idler + 0x218",requires_nonzero="0x47eb30d",
                zero_flag_reaches_slot_in_cfg=True)


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(co.patch.unwind.index(elf))
    addr,info = co.patch.unwind._info(elf)
    def end(pc):
        record = info._parse_entry_at(idx[pc]-addr)
        check(record["initial_location"]==pc,"application frame")
        return pc+record["address_range"]
    entry(data,elf)
    constructors(data,end)
    editor(data,end)
    return dict(game=dict(constructor=hex(CREATE),slot=hex(CALL),target=hex(INIT),
                          continuation=hex(CALL+3),receiver=order(data,end)),
                editor=dict(slot="0x356c789",target="0x356e210",loop_call="0x356c95c"),
                frames=frames(data,end),references=inventory(elf))


def verify(stock,product):
    a,b = inspect(stock),inspect(product)
    check(a==b,"different startup order")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **a,scope="One ordinary ELF entry, stable receiver tables, private stack and "
                "synchronous SysV returns. The outer game initializer site executes at most once "
                "and returns before this loop. No bound on other indirect dispatch, nested "
                "callbacks, tasks or earlier pumps, or on loads through other routes.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
