"""Post-sample frontend paths. Data-dependent branches remain conditional.

Plain localization strings need no expansion. Both render and frontend
perform an event drain through the same singleton. Distinguish draining
an existing SDL batch from entering the device pump. No estimate of
thread speed or the duration of any of these operations is used.
"""
import hashlib
import io
import struct

from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
EVENTS = 0x551D980
POLL = 0x47DD378
SENTINELS = 0x4CC53E0


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def expect(data,pc,*ops):
    for op in ops:
        i = next(DIS.disasm(data[pc:pc+15],pc,1),None)
        check(i and (i.mnemonic+" "+i.op_str).strip()==op,(hex(pc),op))
        pc += i.size
    return pc


def through(data,pc,end,*ops):
    check(expect(data,pc,*ops)==end,("gap",hex(pc)))


def bindings(data):
    elf = ELFFile(io.BytesIO(data))
    table = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(table["sh_link"])
    for pc,name in ((0x8021A0,"memchr"),(0x801EB0,"memcpy"),(0x802010,"pthread_mutex_lock"),
                    (0x801FE0,"pthread_mutex_unlock"),(0x801F30,"_Znwm")):
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + "),"PLT")
        check([(r["r_info_type"],symbols.get_symbol(r["r_info_sym"]).name)
               for r in table.iter_relocations() if r["r_offset"]==pc+i.size+i.disp]==[(7,name)],
              ("library binding",name))
    slots = {0x479BE10:0x479BE68,0x479BE30:0x35406D0,0x479BE70:0x3AFE8B0,
             0x47EA468:0x3798A90,0x47EA1F0:0x3798930,0x47EA470:0x3798AA0,POLL:0x305CB30}
    records = struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
    check(sorted(r for r in records if r[0] in slots)==sorted((a,8,t) for a,t in slots.items())
          and data[0x3AFE8B0:0x3AFE8BD]==b"10CSdlEvents\0","event and render bindings")


def normal(data,start,end,arms=None):
    """Follow both sides of each branch except explicitly proved arms."""
    code = {i.address:i for i in DIS.disasm(data[start:end],start)}
    seen = {}
    work = [start]
    arms = arms or {}
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        check(pc in code,("outside normal body",hex(pc)))
        i = code[pc]
        dest = []
        if i.mnemonic.startswith("j"):
            check(i.operands[0].type==X86_OP_IMM,"computed branch")
            dest.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp","ret"):
            dest.append(pc+i.size)
        if pc in arms:
            check(len(dest)==2 and arms[pc] in dest,("unexpected arm",hex(pc)))
            dest = [arms[pc]]
        seen[pc] = dest
        work.extend(dest)
    check(arms.keys()<=seen.keys(),"missing branch")
    return {p:code[p] for p in seen},seen


def lookup(data):
    # The lookup only reads its 14-byte literal and the localization
    # index/blob. The integer mixer has two outputs in its caller's frame.
    expect(data,0x351BFA0,"push r14","push rbx","push rax","mov rdx, rsi","mov rsi, rdi",
           "mov rax, qword ptr [rip + 0x20019af]","mov r14, qword ptr [rax]",
           "xor edi, edi","call 0x34aa420","movabs r8, 0x100000000",
           "movsxd rbx, dword ptr [r14 + 0x44]","test rbx, rbx","je 0x351c059",
           "mov edi, eax","mov rsi, qword ptr [r14 + 0x38]")
    expect(data,0x351C03D,"mov rax, qword ptr [rip + 0x200191c]","movsxd rcx, dword ptr [rsi + 8]",
           "mov rdx, qword ptr [rax + 0x28]","lea rax, [rdx + rcx]",
           "mov edx, dword ptr [rdx + rcx - 4]","xor r8d, r8d","jmp 0x351c05d")
    expect(data,0x34AA420,"push rbx","sub rsp, 0x10","mov ebx, edx","mov rdx, rsi",
           "mov dword ptr [rsp + 0xc], edi","mov dword ptr [rsp + 8], 0","lea rdi, [rsp + 0xc]",
           "lea rsi, [rsp + 8]","mov ecx, ebx","call 0x34aa210")
    expect(data,0x34AA3BC,"mov dword ptr [rdi], r11d","and eax, 0xffffff00","or eax, r8d",
           "mov dword ptr [rsi], eax","pop rbx","pop rbp","ret")
    for start,end,calls,bases,writes in (
            (0x351BFA0,0x351C068,{0x351BFB6:"0x34aa420"},{"rip","rax","r14","rsi","rdx"},set()),
            (0x34AA420,0x34AA49F,{0x34AA442:"0x34aa210"},{"rsp"},{0x34AA42A,0x34AA42E}),
            (0x34AA210,0x34AA3CC,{},{"rdi","rsi","rdx"},{0x34AA3BC,0x34AA3C7})):
        body,_ = normal(data,start,end)
        check({pc:i.op_str for pc,i in body.items() if i.mnemonic=="call"}==calls,"lookup calls")
        seen = set()
        for pc,i in body.items():
            if i.mnemonic in ("lea","nop"):
                continue
            for op in i.operands:
                if op.type!=X86_OP_MEM:
                    continue
                check(i.reg_name(op.mem.base) in bases and not op.mem.segment,"lookup memory")
                if op.access&CS_AC_WRITE:
                    seen.add(pc)
        check(seen==writes,"lookup stores")


def localize(data):
    """Warm TLS. Require both optional diagnostics disabled and spare
    room in the pointer vector. The key itself covers a lookup miss."""
    through(data,0x171CEE0,0x171CEF9,"mov edx, 0xe","mov rdi, r14",
            "lea rsi, [rip + 0x215cb43]","xor ecx, ecx","xor r8d, r8d","call 0x3508370")
    key = 0x171CEEF+0x215CB43
    check(data[key:key+15]==b"LOAD_SAVE_GAME\0","key")
    ready = "cmp byte ptr fs:[0xffffffffffffff80], 0"
    expect(data,0x3508370,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x28","mov r15, rdx","mov rbp, rsi","mov rbx, rdi",ready,"je 0x350846d",
           "mov eax, dword ptr fs:[0xffffffffffffff3c]","mov dl, byte ptr fs:[0xffffffffffffff80]",
           "test eax, eax","je 0x3508501","test dl, dl","je 0x350872a",
           "mov rdx, qword ptr fs:[0xffffffffffffff30]","cdqe","mov r13, qword ptr [rdx + rax*8 - 8]",
           "add r13, 1",ready,"jne 0x3508519")
    expect(data,0x3508501,"test dl, dl","je 0x3508824","mov rax, qword ptr fs:[0]",
           "lea r13, [rax - 0x80d8]","mov r12, 0xffffffffffff7f28","add r12d, dword ptr fs:[0]",
           "sub r12d, r13d","add r12d, 0x7fff","test r12d, r12d","jle 0x35085f6",
           "cmp byte ptr [rip + 0x2015416], 0","je 0x3508648")
    through(data,0x3508648,0x3508714,"mov r14, rcx","mov dword ptr [rsp + 0x10], r8d",
            "mov rdi, rbp","mov rsi, r15","call 0x351bfa0","test rax, rax","jne 0x3508689",
            "test rbp, rbp","je 0x3508714","movabs rax, 0xffffffffff","and rax, r15",
            "movabs rcx, 0xffffff0000000000","and rdx, rcx","or rdx, rax","mov rax, rbp",
            "mov rdi, rax","mov rsi, rdx","mov rdx, rbp","mov rcx, r15","mov r8, r14",
            "mov r9d, dword ptr [rsp + 0x10]","push r12","push r13","call 0x3508db0",
            "add rsp, 0x10","mov r15d, eax","cmp r12d, r15d","cmovl r15d, r12d",
            "movsxd rax, r15d","lea rbp, [rax + r13]","mov byte ptr [r13 + rax], 0",ready,
            "je 0x35087b3","mov qword ptr [rsp + 0x18], rbp","mov rax, qword ptr fs:[0]",
            "lea rdi, [rax - 0xd8]","mov esi, dword ptr fs:[0xffffffffffffff3c]",
            "lea rdx, [rsp + 0x18]","call 0x3516950","mov qword ptr [rbx], r13",
            "mov dword ptr [rbx + 8], r15d","mov byte ptr [rbx + 0xc], 0","mov rax, rbx",
            "add rsp, 0x28","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    # [FS:0]-0xd8+0x14 is precisely the count just loaded as ESI.
    # For size < capacity the new entry is the last one, so JE skips
    # the rotation as well as the reallocation and virtual release.
    expect(data,0x3516950,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x18","mov ebp, esi","mov r14, rdi","movsxd r15, dword ptr [rdi + 0x14]",
           "cmp r15d, dword ptr [rdi + 0x10]","jne 0x3516a1a")
    expect(data,0x3516A1A,"mov rax, qword ptr [r14 + 8]","mov rcx, qword ptr [rdx]",
           "mov qword ptr [rax + r15*8], rcx","lea eax, [r15 + 1]",
           "mov dword ptr [r14 + 0x14], eax","mov rcx, qword ptr [r14 + 8]",
           "movsxd r12, ebp","lea r8, [rcx + r12*8]","lea rdx, [rcx + r15*8]",
           "cmp r8, rdx","je 0x3516ae1")
    expect(data,0x3516AE1,"shl r12, 3","add r12, qword ptr [r14 + 8]","mov rax, r12",
           "add rsp, 0x18","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    lookup(data)
    literal_copy(data)
    return dict(call="0x171cef4",literal="LOAD_SAVE_GAME",search="0x3508edd",copy="0x350910d",
                diagnostic_bytes=["0x551d959","0x551d95a"],expansion="0x3509274")


def literal_copy(data):
    # The initial qword 100 at +0xc0 is capacity 100 and count 0.
    # Append of one 32-byte pair stores (key,resolved). The caller
    # immediately pops that pair. Search consumes the second descriptor.
    expect(data,0x3515480,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x28","mov r15, rdx","mov ebx, esi","mov r13, rdi",
           "movsxd rbp, dword ptr [rdi + 0x14]","cmp ebp, dword ptr [rdi + 0x10]","jne 0x3515554")
    expect(data,0x3515554,"mov rax, qword ptr [r13 + 8]","shl rbp, 5","movups xmm0, xmmword ptr [r15]",
           "movups xmmword ptr [rax + rbp], xmm0","movups xmm0, xmmword ptr [rcx]",
           "movups xmmword ptr [rax + rbp + 0x10], xmm0","movsxd rcx, dword ptr [r13 + 0x14]",
           "add rcx, 1","mov dword ptr [r13 + 0x14], ecx","mov r8, qword ptr [r13 + 8]",
           "movsxd rax, ebx","mov rsi, rax","shl rsi, 5","add rsi, r8","mov r9, rcx","shl r9, 5",
           "lea rdx, [r8 + r9]","add rdx, -0x20","cmp rsi, rdx","je 0x3515693")
    expect(data,0x3515693,"shl rax, 5","add rax, qword ptr [r13 + 8]","add rsp, 0x28",
           "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    check(6*8+0xd48+8==0xd80,"formatter stack arguments")
    expect(data,0x3508DB0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0xd48","mov dword ptr [rsp + 0x5c], r9d","mov qword ptr [rsp + 0x78], r8",
           "mov qword ptr [rsp + 0xa0], rdi","mov qword ptr [rsp + 0xa8], rsi",
           "mov qword ptr [rsp + 0x68], rdx","mov qword ptr [rsp + 0x70], rcx",
           "mov qword ptr [rsp + 0xc0], 0x64","lea rax, [rip + 0x1292488]",
           "mov qword ptr [rsp + 0xb0], rax","lea rax, [rsp + 0xc8]","mov qword ptr [rsp + 0xb8], rax",
           "lea rdi, [rsp + 0xb0]","lea rdx, [rsp + 0x68]","lea rcx, [rsp + 0xa0]","xor esi, esi",
           "call 0x3515480","mov rcx, qword ptr [rsp + 0xd80]","movsxd rax, dword ptr [rsp + 0xd88]",
           "mov qword ptr [rsp + 0x60], rax","mov r15d, dword ptr [rsp + 0xc4]",
           "mov qword ptr [rsp + 0x10], rcx","test r15d, r15d","je 0x350946d",
           "mov rax, qword ptr [rsp + 0x60]","mov rcx, qword ptr [rsp + 0xd80]","add rax, rcx",
           "mov qword ptr [rsp + 0x18], rax","mov qword ptr [rsp + 0x10], rcx","jmp 0x3508e96")
    expect(data,0x3508E80,"mov qword ptr [rsp + 0x10], rbp","mov r15d, dword ptr [rsp + 0xc4]",
           "test r15d, r15d","je 0x350946d","mov rax, qword ptr [rsp + 0xb8]","movsxd rcx, r15d",
           "add r15d, -1","shl rcx, 5","movups xmm0, xmmword ptr [rcx + rax - 0x20]",
           "movups xmm1, xmmword ptr [rcx + rax - 0x10]","movaps xmmword ptr [rsp + 0x30], xmm1",
           "movaps xmmword ptr [rsp + 0x20], xmm0","mov dword ptr [rsp + 0xc4], r15d",
           "mov r14, qword ptr [rsp + 0x30]","mov r12d, dword ptr [rsp + 0x38]",
           "movsxd rbp, r12d","mov rdi, r14","mov esi, 0x24","mov rdx, rbp","call 0x8021a0",
           "test rax, rax","je 0x3508f60","mov rbx, rax","lea r13, [rax + 1]","add rbp, r14",
           "sub rbp, r13","mov rdi, r13","mov esi, 0x24","mov rdx, rbp","call 0x8021a0",
           "test rax, rax","je 0x3508fa0","mov rcx, rax","cmp rax, r13","je 0x3509076",
           "mov rax, rbx","sub rax, r14","je 0x3509246")
    # A three-byte "$A$" has matches at indices 0 and 2. This is a
    # counterexample to unconditional bypass, not a flag access.
    expect(data,0x3509246,"mov r12, r13","mov r15, qword ptr [rsp + 0x10]",
           "mov byte ptr [rsp + 0xf], 0","lea rax, [rsp + 0xf]","mov qword ptr [rsp], rax",
           "mov rdi, r15","mov rsi, qword ptr [rsp + 0x18]","mov rdx, rbx","mov rbp, rcx",
           "mov r8, qword ptr [rsp + 0x78]","mov r9d, dword ptr [rsp + 0x5c]","call 0x3507950")
    # No '$', 0 < length < space. This route has precisely one memcpy,
    # advances by length and skips both the overflow diagnostic and free.
    expect(data,0x3508F60,"mov rax, qword ptr [rsp + 0x38]","mov rcx, rax","shl rcx, 0x20",
           "je 0x350922f","mov rbx, qword ptr [rsp + 0x18]","mov rbp, qword ptr [rsp + 0x10]",
           "sub rbx, rbp","jns 0x3509020")
    expect(data,0x3509020,"cdqe","cmp rbx, rax","jb 0x3508f92","mov rbx, rax",
           "test rbx, rbx","je 0x3509115","mov rdi, rbp","mov rsi, r14","jmp 0x350910a")
    expect(data,0x350910A,"mov rdx, rbx","call 0x801eb0","add rbp, rbx",
           "cmp byte ptr [rip + 0x201483e], 0","je 0x3508e80")
    expect(data,0x350946D,"mov rbx, qword ptr [rsp + 0x10]","sub rbx, qword ptr [rsp + 0xd80]",
           "cmp rbx, qword ptr [rsp + 0x60]","jb 0x35094b4")
    expect(data,0x35094B4,"lea rax, [rip + 0x1291dc5]","mov qword ptr [rsp + 0xb0], rax",
           "mov dword ptr [rsp + 0xc4], 0","mov rdi, qword ptr [rsp + 0xb8]","lea rax, [rsp + 0xc8]",
           "cmp rdi, rax","je 0x35094ed")
    expect(data,0x35094ED,"mov eax, ebx","add rsp, 0xd48","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","ret")


def display(data):
    drain = ("call 0x353ea30","mov rcx, qword ptr [rax]","mov rdi, rax","call qword ptr [rcx + 0x18]")
    through(data,0x171CFAD,0x171D000,"cvttss2si edx, dword ptr [rsp + 0xc]",
            "mov rdi, rbx","mov rsi, r15","xor ecx, ecx","mov r8d, 1","call 0xe36ba0",
            "mov rsi, qword ptr [rsp + 0xb0]","lea r12, [rsp + 0xc0]","cmp rsi, r12",
            "mov r13, rbp","je 0x171cff2","mov rdx, qword ptr [rsp + 0xc0]",
            "add rdx, 1","mov rdi, r15","call 0x34a1470",*drain)
    expect(data,0xE36BA0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x68","mov ebx, r8d","mov r12d, ecx","mov ebp, edx","mov r15, rsi",
           "mov r13, rdi","call 0x2f57dc0","test al, al","je 0xe36edf",
           "cmp qword ptr [rip + 0x3ca0fa7], 0","je 0xe36eca",
           "mov dword ptr [rsp + 0x64], ebp","mov dword ptr [rsp + 0x60], ebx",
           "call 0x2f0c930","mov rdi, rax","call 0x2f0c9c0")
    # On the initialized receiver branch the three actual ELF bindings
    # are return, zero-return, return. R14B=1 so the draw cannot be
    # discarded by assuming the gate always returns false.
    expect(data,0x2F57DC0,"push rbp","push r15","push r14","push r12","push rbx",
           "sub rsp, 0x1c0","mov r15, rdi","lea rax, [rip + 0x189268f]",
           "call qword ptr [rax]","mov rdi, qword ptr [r15 + 0x10]",
           "lea rax, [rip + 0x189240a]","call qword ptr [rax]","mov cl, byte ptr [r15 + 0x90]",
           "test eax, eax","je 0x2f57e37")
    expect(data,0x2F57E37,"mov r14b, 1","test cl, cl","jne 0x2f58207")
    expect(data,0x2F58207,"lea rax, [rip + 0x1892262]","call qword ptr [rax]","mov eax, r14d",
           "add rsp, 0x1c0","pop rbx","pop r12","pop r14","pop r15","pop rbp","ret")
    expect(data,0x3798A90,"ret")
    expect(data,0x3798930,"xor eax, eax","ret")
    expect(data,0x3798AA0,"ret")
    expect(data,0x2F0C9C0,"mov rdi, qword ptr [rip + 0x1db7971]","mov rax, qword ptr [rdi]",
           "jmp qword ptr [rax + 0x30]")
    through(data,0xE36ECA,0xE36EFC,"mov rdi, r13","mov rsi, r15","mov edx, 1","xor ecx, ecx",
            "xor r8d, r8d","call 0x20015a0",*drain,"add rsp, 0x68","pop rbx","pop r12",
            "pop r13","pop r14","pop r15","pop rbp","ret")
    code,edges = normal(data,0xE36BA0,0xE36EFC)
    check([p for p,i in code.items() if i.mnemonic=="ret"]==[0xE36EFB],"extra render exit")
    check(all(p<0xE36EDF or edges[p]==[p+i.size] for p,i in code.items() if i.mnemonic!="ret"),
          "render epilogue")
    check(all(p>=0xE36EDF or all(q<=0xE36EDF for q in dest) for p,dest in edges.items()),
          "bypassed nested drain")
    return dict(gate="0x2f57dc0",ready_nonzero_returns=1,ui_global=hex(0xE36BD1+0x3CA0FA7),
                unresolved_when_set="0x2f0c9ca",unresolved_when_null="0xe36eda",
                drains=["0xe36eea","0x171cffd"])


def singleton(data):
    # Stable object constructed by this allocation path. Bind the slot
    # from the actual derived vptr, not the initial CPdxEvents table.
    expect(data,0x353EA30,f"mov rax, qword ptr [rip + {EVENTS-0x353EA37:#x}]","ret")
    expect(data,0x353EA50,"push r14","push rbx","push rax","cmp qword ptr [rip + 0x1fdef24], 0",
           "je 0x353ea66","add rsp, 8","pop rbx","pop r14","ret","mov edi, 0x70",
           "call 0x801f30","mov rbx, rax","mov rdi, rax","call 0x353ec60",
           f"mov qword ptr [rip + {EVENTS-0x353EA82:#x}], rbx","add rsp, 8","pop rbx","pop r14","ret")
    expect(data,0x353EC60,"push r15","push r14","push rbx","mov rbx, rdi","call 0x353eaa0",
           "lea rax, [rip + 0x125d1a4]","mov qword ptr [rbx], rax","mov word ptr [rbx + 0xc], 0",
           "mov dword ptr [rbx + 0x10], 0","mov byte ptr [rbx + 0x14], 0",
           "mov dword ptr [rbx + 0x18], 0","mov byte ptr [rbx + 0x1c], 0",
           "mov dword ptr [rbx + 0x20], 0","mov byte ptr [rbx + 0x24], 0",
           "mov dword ptr [rbx + 0x28], 0","mov byte ptr [rbx + 0x2c], 0",
           "mov dword ptr [rbx + 0x30], 0","lea r14, [rbx + 0x58]","xorps xmm0, xmm0",
           "movups xmmword ptr [rbx + 0x38], xmm0","movups xmmword ptr [rbx + 0x44], xmm0",
           "mov rdi, r14","call 0x3545d20","call 0x3055c20","pop rbx","pop r14","pop r15","ret")
    check(0x353EC74+0x125D1A4+0x18==0x479BE30,"derived event slot")
    expect(data,0x35406D0,"push rbx","sub rsp, 0x40","lea rbx, [rsp + 8]",
           "nop word ptr [rax + rax]","mov rdi, rbx","call 0x3055580","test eax, eax",
           "jne 0x35406e0","add rsp, 0x40","pop rbx","ret")
    # The relocation points to a lazy thunk, not to the poll body. With
    # no SDL_DYNAMIC_API override, the built-in table is written in
    # order. Verify every destination so no later slot can replace ours.
    expect(data,0x3055580,f"jmp qword ptr [rip + {POLL-0x3055586:#x}]")
    expect(data,0x305CB30,"push rbx","mov rbx, rdi","call 0x30641a0","mov rdi, rbx","pop rbx",
           f"jmp qword ptr [rip + {POLL-0x305CB43:#x}]")
    expect(data,0x30641A0,"push r14","push rbx","push rax","lea rdi, [rip + 0x1c611e9]",
           "call 0x30e4650","cmp byte ptr [rip + 0x1c611d9], 0","jne 0x3064275",
           "lea rdi, [rip + 0xa2972c]","call 0x3091d00","test rax, rax","je 0x3064254")
    name = 0x30641C4+0xA2972C
    check(data[name:name+16]==b"SDL_DYNAMIC_API\0","dynamic API selector")
    expect(data,0x3064254,"lea rsi, [rip + 0x1778e95]","mov edi, 1","mov edx, 0x1a18",
           "call 0x3058c80","test eax, eax","js 0x3064288","mov byte ptr [rip + 0x1c6111b], 1",
           "lea rdi, [rip + 0x1c61118]","add rsp, 8","pop rbx","pop r14","jmp 0x30e46a0")
    table = 0x306425B+0x1778E95
    pc = expect(data,0x3058C80,"push rbx","mov ebx, 0xffffffff","cmp edi, 1","jne 0x305ba68",
                "cmp edx, 0x1a18","ja 0x305ba68","lea rax, [rip + 0x89e5e]",
                "mov qword ptr [rip + 0x1784447], rax","lea rax, [rip + 0x1784440]")
    check(table==0x3058CA9+0x1784447==0x3058CB0+0x1784440,"table identity")
    resolved = {}
    for offset in range(8,0x1A18,8):
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(i.mnemonic=="lea" and i.op_str.startswith("rcx, [rip + "),"initializer target")
        pc += i.size
        resolved[table+offset] = pc+i.disp
        pc = expect(data,pc,f"mov qword ptr [rip + {table+offset-pc-7:#x}], rcx")
    check(pc==0x305BA4C and resolved[POLL]==0x3065E10,"wrong SDL polling slot")
    expect(data,pc,"xor ebx, ebx","cmp rsi, rax","je 0x305ba68")
    expect(data,0x305BA68,"mov eax, ebx","pop rbx","ret")
    return dict(object=hex(EVENTS),vtable="0x479be18",drain="0x35406d0",lazy="0x305cb30",
                slot=hex(POLL),builtin=hex(resolved[POLL]))


def poll(data):
    """A pending sentinel skips device polling. The drain discards the
    stack event (56 bytes) and tests only the return value. On a sentinel
    or an empty or failed read it returns. Otherwise it asks again.
    """
    expect(data,0x3065E10,"xor esi, esi","jmp 0x3065e20")
    expect(data,0x3065E20,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x38","mov r12d, esi","mov r13, rdi","call 0x309f220",
           "mov r14, rax","xor ebx, ebx","test r12d, r12d","sete bl",
           f"lea rdi, [rip + {SENTINELS-0x3065E4B:#x}]","call 0x30e4600",
           "test eax, eax","jne 0x3065e5e","mov edi, 1","call 0x3065d70",
           "xor ebp, ebp","mov rdi, r13","mov esi, 1","mov edx, 2","xor ecx, ecx",
           "mov r8d, 0xffff","mov r9d, ebx","call 0x30646a0","test eax, eax","js 0x3066078",
           "mov ebx, eax","test r12d, r12d","je 0x3065ebd")
    expect(data,0x309F220,"mov rax, qword ptr [rip + 0x1c27a29]","ret")
    expect(data,0x30E4600,"mov eax, dword ptr [rdi]","ret")
    expect(data,0x3065EBD,"test r13, r13","je 0x3065ed1","cmp dword ptr [r13], 0x7f00",
           "jne 0x3065f26","jmp 0x3066078")
    expect(data,0x3065F26,"xor ebp, ebp","test ebx, ebx","setne bpl","jmp 0x3066078")
    expect(data,0x3066078,"mov eax, ebp","add rsp, 0x38","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","ret")
    # A zero counter permits additional work, in particular a call via
    # device+0x238. Do not apply the no-dispatch result on this arm.
    expect(data,0x3065D70,"push rbp","push rbx","sub rsp, 0x38","mov ebp, edi",
           "call 0x309f220","mov rbx, rax","call 0x3069090","test rbx, rbx",
           "je 0x3065d93","mov rdi, rbx","call qword ptr [rbx + 0x238]")
    expect(data,0x3065DE2,"mov rbx, rsp","mov edx, 0x38","mov rdi, rbx","xor esi, esi",
           "call 0x3092700","mov dword ptr [rsp], 0x7f00","mov rdi, rbx","call 0x3066250")
    return dict(counter=hex(SENTINELS),device_pump="0x3065e59",device_callback="0x3065d8d",
                poll="0x3065e78",sentinel="0x7f00")


def dequeue(data):
    """Under action=2 and writable output, exclude the enqueue switch
    and wakeup callback. Keep all traversal and removal branches. The
    special type 0x201 has separate pointed data and is excluded here.
    """
    expect(data,0x30646A0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x138","mov r12d, r9d","mov dword ptr [rsp + 8], r8d",
           "mov dword ptr [rsp + 0x18], ecx","mov ebx, edx","mov ebp, esi","mov r15, rdi",
           "mov rdi, qword ptr [rip + 0x1c60cd5]","test rdi, rdi","je 0x30646f8",
           "call 0x30df7d0","test eax, eax","je 0x30646f8")
    expect(data,0x30646F8,"cmp dword ptr [rip + 0x1c60ca9], 0","je 0x30649da","test ebx, ebx",
           "mov dword ptr [rsp + 0x68], ebx","mov qword ptr [rsp], r15","je 0x3064a0c",
           "cmp ebx, 2","mov edi, dword ptr [rsp + 0x18]","jne 0x306476b",
           "mov rax, qword ptr [rip + 0x1c60cab]","test rax, rax","je 0x3064760",
           "mov rcx, qword ptr [rip + 0x1c60ca7]")
    expect(data,0x3064740,"mov rdx, rcx","mov rcx, rax","mov rax, qword ptr [rax + 0xc8]",
           "mov qword ptr [rcx + 0xc8], rdx","test rax, rax","jne 0x3064740",
           "mov qword ptr [rip + 0x1c60c78], rcx","mov qword ptr [rip + 0x1c60c65], 0",
           "mov r14, qword ptr [rip + 0x1c60c46]","test r14, r14","je 0x3065a08",
           "test r15, r15","sete al","cmp ebx, 2","setne cl","or cl, al","movzx eax, cl",
           "mov dword ptr [rsp + 0x64], eax","test r15, r15","je 0x3065aa2",
           "mov dword ptr [rsp + 0x6c], r12d","xor ebx, ebx","mov dword ptr [rsp + 0x60], 0",
           "mov r12d, dword ptr [rsp + 8]","mov dword ptr [rsp + 0x10], ebp","jmp 0x30647cd")
    # EBX starts at 0 and cannot be 1 at copy time (capacity EBP=1).
    # Thus the four stores cover exactly [stack+8, stack+64) in the
    # outer drain. Multiple skipped sentinels may reuse the same slot.
    expect(data,0x30647C0,"mov ebp, dword ptr [rsp + 0x10]","test r14, r14","je 0x3065a0a",
           "cmp ebx, ebp","jge 0x3065a0a","mov r13, r14","mov r14, qword ptr [r14 + 0x108]",
           "mov r15d, dword ptr [r13]","cmp r15d, edi","jb 0x30647c0","cmp r15d, r12d",
           "ja 0x30647c0","mov ebp, ebx","movsxd rax, ebx","imul rbx, rax, 0x38",
           "mov rax, qword ptr [r13 + 0x30]","mov rcx, qword ptr [rsp]",
           "mov qword ptr [rcx + rbx + 0x30], rax","movups xmm0, xmmword ptr [r13]",
           "movups xmm1, xmmword ptr [r13 + 0x10]","movups xmm2, xmmword ptr [r13 + 0x20]",
           "movups xmmword ptr [rcx + rbx + 0x20], xmm2","movups xmmword ptr [rcx + rbx + 0x10], xmm1",
           "movups xmmword ptr [rcx + rbx], xmm0","cmp dword ptr [r13], 0x201","jne 0x3064850")
    expect(data,0x3064850,"cmp dword ptr [rsp + 0x68], 2","mov ebx, ebp","mov r12d, dword ptr [rsp + 8]",
           "jne 0x306495a","mov rax, qword ptr [r13 + 0x100]","test rax, rax","je 0x306487c",
           "mov rcx, qword ptr [r13 + 0x108]","mov qword ptr [rax + 0x108], rcx",
           "mov rax, qword ptr [r13 + 0x108]","test rax, rax","je 0x3064896",
           "mov rcx, qword ptr [r13 + 0x100]","mov qword ptr [rax + 0x100], rcx",
           "cmp qword ptr [rip + 0x1c60b1b], r13","je 0x306499e",
           "cmp qword ptr [rip + 0x1c60b16], r13","je 0x30649b9","cmp dword ptr [r13], 0x7f00",
           "jne 0x30648cb",f"lea rdi, [rip + {SENTINELS-0x30648C1:#x}]","mov esi, 0xffffffff",
           "call 0x30e45f0","mov rax, qword ptr [rip + 0x1c60af6]",
           "mov qword ptr [r13 + 0x108], rax","mov qword ptr [rip + 0x1c60ae8], r13",
           "lea rdi, [rip + 0x1c60ac5]","mov esi, 0xffffffff","call 0x30e45f0",
           "mov edi, dword ptr [rsp + 0x18]","cmp r15d, 0x7f00","je 0x3064963",
           "mov ebp, dword ptr [rsp + 0x10]","jmp 0x3064996")
    expect(data,0x3064963,"cmp dword ptr [rsp + 0x6c], 0","je 0x30647c0",
           "mov ebp, dword ptr [rsp + 0x60]","add ebp, dword ptr [rsp + 0x64]",
           f"lea rdi, [rip + {SENTINELS-0x306497D:#x}]","call 0x30e4600",
           "mov edi, dword ptr [rsp + 0x18]","mov dword ptr [rsp + 0x60], ebp",
           "cmp eax, ebp","mov ebp, dword ptr [rsp + 0x10]","jg 0x30647c4",
           "add ebx, 1","jmp 0x30647c4","mov rax, qword ptr [r13 + 0x108]",
           "mov qword ptr [rip + 0x1c60a0c], rax","cmp qword ptr [rip + 0x1c60a0d], r13",
           "jne 0x30648b0","mov rax, qword ptr [r13 + 0x100]","mov qword ptr [rip + 0x1c609f9], rax",
           "cmp dword ptr [r13], 0x7f00","je 0x30648ba","jmp 0x30648cb")
    expect(data,0x3065A08,"xor ebx, ebx","mov rdi, qword ptr [rip + 0x1c5f98f]",
           "test rdi, rdi","je 0x3065a1b","call 0x30df860","cmp dword ptr [rsp + 0x68], 0",
           "jne 0x3065a8e")
    expect(data,0x3065A8E,"mov eax, ebx","add rsp, 0x138","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","ret")
    expect(data,0x30E45F0,"mov eax, esi","lock xadd dword ptr [rdi], eax","ret")
    for start,invalid,fn,success in ((0x30DF7D0,0x30DF7F2,0x802010,0x30DF807),
                                     (0x30DF860,0x30DF882,0x801FE0,0x30DF897)):
        expect(data,start,"test rdi, rdi",f"je {invalid:#x}","push rax",f"call {fn:#x}",
               "test eax, eax","lea rsp, [rsp + 8]",f"je {success:#x}")
        expect(data,success,"xor eax, eax","ret")
    body,edges = normal(data,0x30646A0,0x3065AA2,{
        0x30646CE:0x30646D0,0x30646D7:0x30646F8,0x30646FF:0x3064705,
        0x306470F:0x3064715,0x306471C:0x306471E,0x3064793:0x3064799,
        0x3064828:0x3064850,0x306485C:0x3064862,0x3065A14:0x3065A16,0x3065A20:0x3065A8E})
    check({p for p,i in body.items() if i.mnemonic=="call"}==
          {0x30646D0,0x30648C6,0x30648EC,0x306497D,0x3065A16},"other queue callback")
    # Prove the locked decrement cuts every path from event copy to exit.
    work,seen = [0x30647FE],set()
    while work:
        pc = work.pop()
        if pc in seen or pc==0x30648EC:
            continue
        seen.add(pc)
        check(edges[pc],"unpublished queue removal")
        work.extend(edges[pc])
    return dict(positions=len(body),counter_dec="0x30648ec",sentinel_dec="0x30648c6",
                publication="0x30e45f2",private_output=[8,64])


def examples():
    """Small input controls for the branch premises, not game traces."""
    token = b"$A$"
    first = token.index(0x24)
    second = token.index(0x24,first+1)
    check(first==0 and second!=first+1,"not a token")
    # One pending sentinel, no concurrent queue changes. The drain
    # calls GET once. The type=0x7f00 removal decrements both counters.
    # The new sentinel count 0 is not greater than the skip count 0.
    # The poll returns 0, the outer drain reads 0 and enters the pump.
    pending = 1
    after = pending-1
    check(not after>0 and after==0,"unexpected sentinel state")
    return dict(template=token.decode(),expansion=True,initial_sentinels=pending,
                second_drain_sentinels=after,second_enters_device_pump=True,
                scope="Conditional edge witnesses only. Neither establishes a flag access.")


def analyze(data):
    bindings(data)
    return dict(localization=localize(data),display=display(data),events=singleton(data),
                poll=poll(data),dequeue=dequeue(data))


def verify(stock,product):
    result = analyze(stock)
    check(result==analyze(product),"different frontend suffix")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **result,controls=examples(),assumptions=[
                    "Normal SysV returns, private valid stack, stable live objects, standard library "
                    "bindings and separate storage for all listed structures and definitions.",
                    "Text result only: warm TLS, spare pointer capacity, both diagnostic bytes zero, "
                    "valid localization table, 0 < resolved byte length < remaining space and no '$'. "
                    "A lookup miss uses the literal itself.",
                    "Rendering gate result only: receiver byte at +0x90 nonzero and the original "
                    "three relocated function pointers unchanged.",
                    "Events: stable constructed CSdlEvents singleton and initialized built-in SDL table "
                    "without an override. Active valid queue, successful mutex operations, no copied "
                    "type 0x201. Exclusion of device work requires a nonzero sentinel count at each poll."],
                scope="Plain text formatting and the indicated queue operations cannot access the "
                      "three flags. Each removal publishes earlier stores by this frontend, without "
                      "establishing their order against a parser clear. Rendering and the device "
                      "pump remain open. The second drain need not repeat the first one's path.")
