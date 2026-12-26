"""Order the frontend poll against the save reader without a timing model.

For synchronous dispatch the first live status load already sees 2.
In asynchronous mode the mutex held during the frontend query is the
same one used to push and pop the reader's range. It is NOT held around
the parser. Even adjacent queries outside that range can bracket a
callback concurrent with the entire parser.
"""
import hashlib
import io

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile


DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
STATUS = 0x171CE82
RESUME = 0x171D033
SAMPLE = 0x171CEB5
QUERY = 0x171CEBC
PROGRESS = 0x4ACF6A8
POLL_CALLS = {
    0x171CE8F:0xB86960,0x171CE97:0x2F090C0,0x171CEB0:0xE37720,QUERY:0xE37900,
    0x171CEF4:0x3508370,0x171CF44:0x34A1410,0x171CF79:0x801EB0,0x171CFA8:0x3507F30,
    0x171CFC1:0xE36BA0,0x171CFED:0x34A1470,0x171CFF2:0x353EA30,0x171CFFD:None,
    0x171D016:0x801C70,0x171D024:0x8026F0}
OPAQUE = {0x171CE8F,0x171CE97,0x171CEF4,0x171CFC1,0x171CFFD}


def check(condition,message):
    if not condition:
        raise ValueError(message)


def expect(data,pc,*ops):
    for text in ops:
        i = next(DIS.disasm(data[pc:pc+15],pc,1),None)
        check(i and (i.mnemonic+" "+i.op_str).strip()==text,("instruction",hex(pc),text))
        pc += i.size
    return pc


def through(data,pc,end,*ops):
    check(expect(data,pc,*ops)==end,("gap",hex(pc),hex(end)))


def libraries(data):
    elf = ELFFile(io.BytesIO(data))
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    for pc,fn in ((0x802010,"pthread_mutex_lock"),(0x801FE0,"pthread_mutex_unlock"),
                  (0x800340,"_ZSt20__throw_system_errori"),(0x800460,"_ZSt20__throw_length_errorPKc"),
                  (0x801F30,"_Znwm"),(0x800400,"_ZdlPv"),(0x801EB0,"memcpy"),
                  (0x801C70,"nanosleep"),(0x8026F0,"__errno_location"),(0x8002B0,"memset")):
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + "),"PLT")
        check([(r["r_info_type"],symbols.get_symbol(r["r_info_sym"]).name)
               for r in plt.iter_relocations() if r["r_offset"]==pc+i.size+i.disp]==[(7,fn)],
              ("library binding",fn))


def inline(data):
    """Check both allocator selections, including the no-queue path.

    For ESI=1 the unsigned CMOV picks 2-1, followed by stride 3*256.
    Nonpositive signed worker count and disabled queue both clear R15B.
    The node remains private, so CMPXCHG must see the initial zero.
    """
    expect(data,0x34FEB90,"mov rax, qword ptr [rip + 0x201ecf1]","ret")
    expect(data,0x3501850,"mov eax, esi","mov ecx, 2","sub rcx, rax","cmp esi, 3",
           "mov eax, 1","cmovb rax, rcx","lea rax, [rax + rax*2]","shl rax, 8",
           "mov eax, dword ptr [rdi + rax + 0x3c8]","ret")
    expect(data,0x171CBF3,"call 0x34feb90","mov r12, rax","lea rax, [rsp + 0xb8]",
           "xorps xmm0, xmm0","movaps xmmword ptr [rsp + 0xa0], xmm0",
           "mov qword ptr [rsp + 0xb0], rax","call 0x34f5aa0","lea rcx, [rip + 0x2e1189e]",
           "mov qword ptr [rsp + 0xb8], rcx","mov qword ptr [rsp + 0xc8], rax",
           "mov ebx, dword ptr [rsp + 0xac]","test ebx, ebx","jle 0x171cc71")
    args = ("movzx r8d, r15b","lea rsi, [rsp + 0x10]","lea rcx, [rsp + 0xa0]","call 0x1720120")
    through(data,0x171CC71,0x171CD70,"mov dword ptr [rsp + 0xac], 0",
            "mov rsi, qword ptr [rsp + 0xa0]","mov rdi, qword ptr [rsp + 0xb0]",
            "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]","lea rax, [rsp + 0xc0]",
            "mov qword ptr [rsp + 0xa0], rax","mov dword ptr [rsp + 0xa8], 1","call 0x35058b0",
            "mov r14, rax","mov rbx, r12","lea rax, [rip + 0x30cd129]","cmp byte ptr [rax], 0",
            "je 0x171ccd9","mov rdi, rbx","mov esi, 1","call 0x3501850","test eax, eax",
            "setg r15b","jmp 0x171ccdc","xor r15d, r15d","add r12, 0x400","mov rdi, r14",
            "mov esi, 1","mov rdx, r12","call 0x3502d40","mov rdi, qword ptr [rbx + 0x6d8]",
            "sub rdi, -0x80","test al, al","je 0x171cd32","call 0xb298d0",
            "mov rdi, qword ptr [r14 + 8]","sub rdi, -0x80","mov rdx, qword ptr [rbx + 0x6d8]",
            "sub rdx, -0x80",*args,"jmp 0x171cd70","call 0xb29a10","mov r14d, eax",
            "mov rdi, qword ptr [rbx + 0x6d8]","lea rdx, [rdi + 0x80]",*args,
            "test r14b, r14b","je 0x171cd70","mov rdi, r12","mov esi, 1","call 0x34fe830")
    expect(data,0x1720120,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "push rax","mov r14, rcx","mov r15, rsi","mov r13, rdi",
           "mov eax, dword ptr [rcx + 8]","test r8d, r8d","je 0x1720238")
    expect(data,0x1720238,"test eax, eax","jg 0x172066f")
    alloc = ("mov rax, qword ptr [r13]","mov esi, 0x40","mov rdi, r13","mov edx, 0x40",
             "call qword ptr [rax + 0x10]")
    expect(data,0x172066F,*alloc,"mov rbx, rax","xorps xmm0, xmm0","movaps xmmword ptr [rax], xmm0",
           "movaps xmmword ptr [rax + 0x10], xmm0","movups xmm0, xmmword ptr [r15]",
           "movups xmmword ptr [rax], xmm0","lea rax, [rip + 0x212]","mov qword ptr [rbx + 0x18], rax",
           "lea rax, [rip + 0x2e7]","mov qword ptr [rbx + 0x10], rax",
           "mov qword ptr [rbx + 0x20], r13","mov dword ptr [rbx + 0x28], 1",
           "mov byte ptr [rbx + 0x2c], 0",*alloc,"mov rbp, rax","mov dword ptr [rax], 0",
           "mov qword ptr [rax + 8], r13","mov qword ptr [rax + 0x10], rbx",
           "mov byte ptr [rax + 0x18], 0","lock add dword ptr [rax], 1","lea r12, [r14 + 0xc]",
           "mov r13d, dword ptr [r14 + 0xc]","cmp r13d, dword ptr [r14 + 8]","jne 0x1720815")
    expect(data,0x1720815,"movsxd rax, r13d","mov rcx, qword ptr [r14]",
           "mov qword ptr [rcx + rax*8], rbp","jmp 0x1720893")
    expect(data,0x1720893,"add r13d, 1","mov dword ptr [r12], r13d","add rsp, 8","pop rbx",
           "pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    # Length=1. The only iteration consumes slot zero and invokes the
    # non-null callback. The vector and retained handle then own 2 refs.
    expect(data,0x171CD70,"test r15b, r15b","lea r12, [rsp + 0xc0]","jne 0x171cdb6",
           "movsxd rbx, dword ptr [rsp + 0xac]","test rbx, rbx","je 0x171cdb6",
           "mov r14, qword ptr [rsp + 0xa0]","shl rbx, 3","xor ebp, ebp",
           "nop dword ptr [rax + rax]","mov rax, qword ptr [r14 + rbp]",
           "mov rdi, qword ptr [rax + 0x10]","call 0x3500a70","add rbp, 8",
           "cmp rbx, rbp","jne 0x171cda0","mov rsi, qword ptr [rsp + 0xa0]",
           "mov rax, qword ptr [rsi]","mov qword ptr [rsp + 0x20], rax","test rax, rax",
           "je 0x171cddc","lock add dword ptr [rax], 1","mov rsi, qword ptr [rsp + 0xa0]",
           "test rsi, rsi","je 0x171ce40","mov ebx, dword ptr [rsp + 0xac]","test ebx, ebx",
           "jle 0x171ce27","add rbx, -1","xor ebp, ebp","mov rdi, qword ptr [rsi + rbp*8]",
           "test rdi, rdi","jne 0x171ce15")
    expect(data,0x3500A70,"push rbp","push rbx","push rax","mov cl, 1","xor eax, eax",
           "lock cmpxchg byte ptr [rdi + 0x2c], cl","sete bpl","jne 0x3500a97","mov rbx, rdi",
           "cmp qword ptr [rdi + 0x10], 0","je 0x3500aa0","mov rdi, rbx",
           "call qword ptr [rbx + 0x18]","mov al, 2","xchg byte ptr [rbx + 0x2c], al",
           "mov eax, ebp","add rsp, 8","pop rbx","pop rbp","ret")
    # 2 -> 1 cannot take last release. Retained handle and node still
    # designate exactly the object whose status the frontend just wrote.
    expect(data,0xB23BA0,"push r15","push r14","push r12","push rbx","push rax",
           "lock sub dword ptr [rdi], 1","jne 0xb23c20")
    expect(data,0xB23C20,"add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")
    through(data,0x171CE15,0x171CE40,"call 0xb23ba0","cmp rbx, rbp","jne 0x171ce00",
            "mov rsi, qword ptr [rsp + 0xa0]","mov dword ptr [rsp + 0xac], 0",
            "mov rdi, qword ptr [rsp + 0xb0]","mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]")
    expect(data,0x171CE40,"mov rax, qword ptr [rsp + 0x20]","mov rax, qword ptr [rax + 0x10]",
           "test rax, rax","je 0x171d033","xorps xmm0, xmm0","movss dword ptr [rsp + 0xc], xmm0",
           "lea r14, [rsp + 0x10]","lea r15, [rsp + 0xa0]","jmp 0x171ce82")
    expect(data,STATUS,"mov al, byte ptr [rax + 0x2c]","and al, 0xfe","cmp al, 2","je 0x171d033")
    check(0x172069E+0x212==0x17208B0 and 0x17206A9+0x2E7==0x1720990,"task identities")
    return dict(enable_byte=hex(0x171CCBF+0x30CD129),signed_count_offset=hex((2-1)*3*256+0x3c8),
                submission=["0x171cd2b","0x171cd59"],invoke="0x171cda8",status=[0,1,2],
                resume=hex(RESUME),poll_calls_reached=0)


def mutex(data):
    """Every normal lock acquisition in this interval must succeed.
    Unlock returns directly through pthread_mutex_unlock. Require success
    there too, since its integer return value is not checked by the caller.
    """
    expect(data,0x34FE1D0,"push rax","call 0x802010","test eax, eax","jne 0x34fe1dc",
           "pop rax","ret","mov edi, eax","call 0x800340")
    expect(data,0x34FE200,"jmp 0x801fe0")
    expect(data,0xE37720,"mov rax, qword ptr [rip + 0x3ca0461]","ret")
    # The same stable getter supplies the RDI used at all three sites.
    # The parser is invoked AFTER the opener unlocks and BEFORE the closer
    # locks. Rely only on a clearing call nested in this parser invocation.
    through(data,0x17208B0,0x1720950,"push r15","push r14","push rbx","mov r14, qword ptr [rdi]",
            "mov r15, qword ptr [rdi + 8]","call 0xe37720","mov rbx, rax","test rax, rax",
            "je 0x17208ea","call 0xe37720","lea rcx, [rip + 0x21f609c]","mov rdi, rax",
            "xor esi, esi","mov edx, 0x64","mov r8d, 0x315","call 0xe377d0",
            "lea rax, [rip + 0x33aedaf]","cmp byte ptr [rax], 0","jne 0x1720919",
            "call 0x34aa850","test al, al","je 0x1720919","lea rdi, [rip + 0x213924d]",
            "lea rdx, [rip + 0x2139287]","mov esi, 0x27","xor eax, eax","call 0x34ab3e0",
            "lea rax, [rip + 0x33aed78]","mov rdi, qword ptr [rax]","mov rsi, r14","mov rdx, r15",
            "call 0xbc7f80","call 0xe37720","test rbx, rbx","je 0x172094a","test rax, rax",
            "je 0x172094a","call 0xe37720","mov rdi, rax","call 0xe378d0","pop rbx",
            "pop r14","pop r15","ret")
    through(data,0xE377D0,0xE3787F,"push rbp","push r15","push r14","push r12","push rbx",
            "sub rsp, 0x30","mov r14d, r8d","mov r15, rcx","mov ebp, edx","mov r12d, esi",
            "mov rbx, rdi","mov qword ptr [rsp + 0x20], rdi","call 0x34fe1d0",
            "mov byte ptr [rsp + 0x28], 1","lea rdi, [rbx + 0x30]","mov r8, qword ptr [rbx + 0x38]",
            "movsxd rsi, dword ptr [rbx + 0x44]","lea rcx, [rsi + rsi*2]",
            "mov edx, dword ptr [r8 + rcx*8 - 0x14]","sub ebp, r12d","imul ebp, edx",
            "imul edx, r12d","movsxd rdx, edx","imul rdx, rdx, 0x51eb851f","mov rax, rdx",
            "shr rax, 0x3f","sar rdx, 0x25","add edx, eax","add edx, dword ptr [r8 + rcx*8 - 0x18]",
            "mov dword ptr [rbx + 0x48], edx","movsxd rax, ebp","imul rax, rax, 0x51eb851f",
            "mov rcx, rax","shr rcx, 0x3f","sar rax, 0x25","add eax, ecx",
            "mov dword ptr [rsp + 8], edx","mov dword ptr [rsp + 0xc], eax",
            "mov qword ptr [rsp + 0x10], r15","mov dword ptr [rsp + 0x18], r14d",
            "lea rdx, [rsp + 8]","call 0xe37a90","mov rdi, rbx","call 0x34fe200",
            "add rsp, 0x30","pop rbx","pop r12","pop r14","pop r15","pop rbp","ret")
    expect(data,0xE378D0,"push rbx","mov rbx, rdi","call 0x34fe1d0",
           "mov eax, dword ptr [rbx + 0x44]","test eax, eax","je 0xe378e6","add eax, -1",
           "mov dword ptr [rbx + 0x44], eax","mov rdi, rbx","call 0x34fe200","pop rbx","ret")
    # Only two words in the same 24-byte record are read. Neither is
    # accessed through an unlocked pointer after the unlock call.
    through(data,0xE37900,0xE37958,"push rbp","push r15","push r14","push rbx","push rax",
            "mov r15d, esi","mov rbx, rdi","call 0x34fe1d0","mov rax, qword ptr [rbx + 0x38]",
            "movsxd rcx, dword ptr [rbx + 0x44]","lea rcx, [rcx + rcx*2]",
            "mov r14d, dword ptr [rax + rcx*8 - 0x18]","mov ebp, dword ptr [rax + rcx*8 - 0x14]",
            "mov rdi, rbx","call 0x34fe200","imul ebp, r15d","movsxd rax, ebp",
            "imul rax, rax, 0x51eb851f","mov rcx, rax","shr rcx, 0x3f","sar rax, 0x25",
            "add eax, ecx","add eax, r14d","add rsp, 8","pop rbx","pop r14","pop r15","pop rbp","ret")
    expect(data,0xD4D41C,"call 0xb68300","test al, al","je 0xd4d441",
           "mov rax, qword ptr [rip + 0x3a7a10c]","and dword ptr [rax + 0x19b18], 0xfffffffb",
           "and byte ptr [rax + 0x19bc8], 0xfb","and byte ptr [rax + 0x19c78], 0xfb","pop rbx","ret")
    return dict(object_slot=hex(0xE37727+0x3CA0461),open=["0xe377ef","0xe3786d"],
                parser="0x1720929",close=["0xe378d4","0xe378e9"],query=["0xe3790d","0xe3792a"],
                conditional_clear="0xd4d42c")


def publication(data):
    """Source-of-read argument, never a comparison of progress values."""
    expect(data,0x171CBC1,"mov dword ptr [rsp + 0x50], 0","lea rdi, [rsp + 0x50]",
           "call 0xb86a20","xor edi, edi","call 0x165e640","xor edi, edi","call 0xd4a3d0",
           "mov qword ptr [rsp + 0x230], rbx","mov qword ptr [rsp + 0x10], rbx",
           "mov qword ptr [rsp + 0x18], r14","call 0x34feb90")
    expect(data,0xB86A20,f"mov qword ptr [rip + {PROGRESS-0xB86A27:#x}], rdi","ret")
    expect(data,0xB86A30,f"mov qword ptr [rip + {PROGRESS-0xB86A3B:#x}], 0","ret")
    expect(data,RESUME,"call 0xb86a30")
    expect(data,0xB8D370,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x588","mov r12d, edx","mov r15, rsi","mov r14, rdi",
           f"mov r13, qword ptr [rip + {PROGRESS-0xB8D391:#x}]","test r13, r13","je 0xb8d3df",
           "mov rax, qword ptr [r15 + 0x30]","mov rbx, qword ptr [rax + 8]",
           "mov rax, qword ptr [rbx]","mov rdi, rbx","call qword ptr [rax + 0x80]",
           "imul rbp, rax, 0x64","mov rax, qword ptr [rbx]","mov rdi, rbx",
           "call qword ptr [rax + 0x88]","mov ecx, eax","movsxd rsi, eax","mov rax, rbp",
           "or rax, rsi","shr rax, 0x20","je 0xb8d3d5","mov rax, rbp","cqo","idiv rsi",
           "jmp 0xb8d3db","mov eax, ebp","xor edx, edx","div ecx","xchg dword ptr [r13], eax")
    return dict(slot=hex(PROGRESS),field_exchange="0xb8d3db",sample=hex(SAMPLE),
                premise="A sample reading from a later field exchange by the clearing thread "
                        "orders subsequent frontend reads after publication of that clear. "
                        "Repeated percentage values cannot identify that exchange.")


def identical_range(data):
    """With spare capacity the parser's [0,100] push is invisible to
    the query for every sample, even though the stack depth changes.
    At push, ESI is the old count. At the helper's JE both addresses
    are base + 24*old_count, hence no exchanges run. At pop, decrement
    restores access to the old record. This is a conditional example.
    """
    expect(data,0xE37A90,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x38","mov r15, rdx","mov ebx, esi","mov r12, rdi",
           "movsxd r14, dword ptr [rdi + 0x14]","cmp r14d, dword ptr [rdi + 0x10]","jne 0xe37b7f")
    expect(data,0xE37B7F,"mov rax, qword ptr [r12 + 8]","lea rcx, [r14 + r14*2]",
           "mov rdx, qword ptr [r15 + 0x10]","mov qword ptr [rax + rcx*8 + 0x10], rdx",
           "movups xmm0, xmmword ptr [r15]","movups xmmword ptr [rax + rcx*8], xmm0",
           "movsxd r8, dword ptr [r12 + 0x14]","add r8, 1","mov dword ptr [r12 + 0x14], r8d",
           "mov rsi, qword ptr [r12 + 8]","movsxd r10, ebx","lea rax, [r10 + r10*2]",
           "lea rcx, [rsi + rax*8]","lea rax, [r8 + r8*2]","lea rax, [rsi + rax*8]",
           "add rax, -0x18","cmp rcx, rax","je 0xe37ca1")
    expect(data,0xE37CA1,"lea rax, [r10 + r10*2]","shl rax, 3","add rax, qword ptr [r12 + 8]",
           "add rsp, 0x38","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    # For every parent span s in [0,100], the product used by the
    # arithmetic shift is s*(2^37+28), so the new span is exactly s.
    # The pushed offset is the parent's offset plus 0*s/100.
    residue = 100*0x51eb851f-(1<<37)
    check(0<=residue*100<1<<37,"range scaling")
    return dict(push="0x17208e5",append="0xe37b95",residue=residue,
                condition="Spare capacity, valid nonempty parent with span 0..100 and no other "
                          "range changes. Equal samples produce equal query results before, "
                          "inside and after this reader range.")


def scratch(data):
    """The temporary text release reads a pointer stack in TLS.

    The producer either finds TLS initialized, or sets the guard before
    filling the buffer. This is not a claim about its localization calls.
    Require ordinary non-reentrant use preserving the TLS guard. The
    release then has no calls and shifts pointers only inside the array
    at FS:-0xd0. The count at FS:-0xc4 is decremented on a match.
    """
    ready = "cmp byte ptr fs:[0xffffffffffffff80], 0"
    array = "qword ptr fs:[0xffffffffffffff30]"
    count = "dword ptr fs:[0xffffffffffffff3c]"
    expect(data,0x3508370,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x28","mov r15, rdx","mov rbp, rsi","mov rbx, rdi",ready,"je 0x350846d")
    expect(data,0x350846D,"mov byte ptr fs:[0xffffffffffffff80], 1","mov r12, qword ptr fs:[0]",
           "lea r13, [r12 - 0x80d8]","mov edx, 0x8058","mov rdi, r13","xor esi, esi",
           "mov qword ptr [rsp + 8], rcx","mov r14d, r8d","call 0x8002b0",
           "lea rax, [rip + 0x1292d43]","mov qword ptr fs:[0xffffffffffffff28], rax",
           "lea rax, [r12 - 0xc0]",f"mov {array}, rax","mov dword ptr fs:[0xffffffffffffff38], 8")
    check(-0x80d8+0x8058==-0x80,"TLS fill clobbers ready byte")
    through(data,0x3507F30,0x3507FEA,"push rbp","push r15","push r14","push r13","push r12",
            "push rbx","push rax","movsxd r13, dword ptr [rdi + 8]","add r13, qword ptr [rdi]",
            ready,"je 0x3508120","mov rax, qword ptr fs:[0]","lea rax, [rax - 0x80d8]",
            "cmp r13, rax","jb 0x3508111",ready,"je 0x35081a8","mov rax, qword ptr fs:[0]",
            "lea rax, [rax - 0xd8]","cmp r13, rax","jae 0x3508111",ready,"je 0x3508289",
            f"mov ebp, {count}","lea r15, [rip + 0x1293238]","lea r14, [rip - 0xe7]",
            "lea r12, [rip + 0x12bf56a]","nop","test ebp, ebp","jle 0x3508111","add rbp, -1",
            ready,"je 0x3507fea",f"mov rax, {array}","mov ebx, ebp",
            "cmp qword ptr [rax + rbx*8], r13","jne 0x3507fc0","jmp 0x350805c")
    through(data,0x350805C,0x3508120,ready,"je 0x35082f8",f"mov r9d, {count}","mov rcx, rbp",
            "not rcx","add rcx, r9","test ecx, ecx","jle 0x3508104","lea rdx, [r9 - 2]",
            "mov r8d, ecx","cmp edx, ebp","jne 0x3508094","xor edx, edx","jmp 0x35080e6",
            "mov r10d, ebp","not r10d","add r10d, r9d","and r10d, 0xfffffffe","xor edx, edx",
            "mov rdi, rbp","nop word ptr cs:[rax + rax]",f"mov rcx, {array}",
            "mov rax, qword ptr [rcx + rdi*8 + 8]","lea rsi, [rdx + rbx]",
            "mov qword ptr [rcx + rsi*8], rax",f"mov rax, {array}",
            "mov rcx, qword ptr [rax + rdi*8 + 0x10]","mov qword ptr [rax + rsi*8 + 8], rcx",
            "add rdx, 2","add rdi, 2","cmp r10, rdx","jne 0x35080b0","test r8b, 1",
            "je 0x3508104",f"mov rax, {array}","add rbp, rdx",
            "mov rcx, qword ptr [rax + rbp*8 + 8]","add rbx, rdx",
            "mov qword ptr [rax + rbx*8], rcx","add r9d, -1",f"mov {count}, r9d",
            "add rsp, 8","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def poll(data):
    """One full iteration. Follow success, retry and exceptional exits.

    The first three calls precede the sample. The query has to return
    before any text, render, platform or sleep call. The interrupt retry
    uses only nanosleep and __errno_location until the next status test.
    """
    through(data,0x171CE70,0x171CE8F,"mov rax, qword ptr [rsp + 0x20]",
            "mov rax, qword ptr [rax + 0x10]","test rax, rax","je 0x171d033",
            "mov al, byte ptr [rax + 0x2c]","and al, 0xfe","cmp al, 2","je 0x171d033")
    through(data,0x171CE8F,RESUME,"call 0xb86960","mov rdi, rax","call 0x2f090c0",
            "movss xmm0, dword ptr [rsp + 0xc]","mulss xmm0, dword ptr [rip + 0x215bf42]",
            "movss dword ptr [rsp + 0xc], xmm0","call 0xe37720","mov esi, dword ptr [rsp + 0x50]",
            "mov rdi, rax","call 0xe37900","xorps xmm0, xmm0","cvtsi2ss xmm0, eax",
            "mulss xmm0, dword ptr [rip + 0x214d0a4]","movss dword ptr [rsp + 0x64], xmm0",
            "mov rbp, r13","mov rbx, qword ptr [r13 + 0xe8]","mov edx, 0xe","mov rdi, r14",
            "lea rsi, [rip + 0x215cb43]","xor ecx, ecx","xor r8d, r8d","call 0x3508370",
            "mov r12, qword ptr [rsp + 0x10]","mov rcx, qword ptr [rsp + 0x18]","movsxd r13, ecx",
            "mov dword ptr [rsp + 0xa0], 0","mov qword ptr [rsp + 0xa8], 0","lea rax, [rsp + 0xc0]",
            "mov qword ptr [rsp + 0xb0], rax","cmp r13d, 0x10","jb 0x171cf59","test ecx, ecx",
            "js 0x171d7ed","lea rsi, [r13 + 1]","mov rdi, r15","xor edx, edx","call 0x34a1410",
            "mov qword ptr [rsp + 0xb0], rax","mov qword ptr [rsp + 0xc0], r13","test r13, r13",
            "je 0x171cf7e","cmp r13, 1","jne 0x171cf70","mov cl, byte ptr [r12]",
            "mov byte ptr [rax], cl","jmp 0x171cf7e","nop dword ptr [rax]","mov rdi, rax",
            "mov rsi, r12","mov rdx, r13","call 0x801eb0","movss xmm0, dword ptr [rsp + 0xc]",
            "addss xmm0, dword ptr [rsp + 0x64]","movss dword ptr [rsp + 0xc], xmm0",
            "mov qword ptr [rsp + 0xb8], r13","mov rax, qword ptr [rsp + 0xb0]",
            "mov byte ptr [rax + r13], 0","mov rdi, r14","call 0x3507f30",
            "cvttss2si edx, dword ptr [rsp + 0xc]","mov rdi, rbx","mov rsi, r15","xor ecx, ecx",
            "mov r8d, 1","call 0xe36ba0","mov rsi, qword ptr [rsp + 0xb0]","lea r12, [rsp + 0xc0]",
            "cmp rsi, r12","mov r13, rbp","je 0x171cff2","mov rdx, qword ptr [rsp + 0xc0]",
            "add rdx, 1","mov rdi, r15","call 0x34a1470","call 0x353ea30","mov rcx, qword ptr [rax]",
            "mov rdi, rax","call qword ptr [rcx + 0x18]","movaps xmm0, xmmword ptr [rip + 0x2159899]",
            "movaps xmmword ptr [rsp + 0x10], xmm0","nop dword ptr [rax]","mov rdi, r14",
            "mov rsi, r14","call 0x801c70","cmp eax, -1","jne 0x171ce70","call 0x8026f0",
            "cmp dword ptr [rax], 4","je 0x171d010","jmp 0x171ce70")
    expect(data,0x171D7ED,"lea rdi, [rip + 0x210ccfd]","call 0x800460")
    literal = 0x171CEEF+0x215CB43
    check(data[literal:literal+15]==b"LOAD_SAVE_GAME\0","localization literal")
    # The allocator tag at [rsp+0xa0] has just been set to zero. On
    # this path 16<=length<=INT32_MAX. The virtual allocator arm needs
    # tag 1, and the null result arm needs zero allocation size.
    expect(data,0x34A1410,"push rax","test rsi, rsi","je 0x34a146c",
           "cmp dword ptr [rdi], 1","jne 0x34a1463")
    expect(data,0x34A1463,"mov rdi, rsi","pop rax","jmp 0x801f30")
    expect(data,0x34A1470,"cmp dword ptr [rdi], 1","jne 0x34a1476","ret","mov rdi, rsi",
           "jmp 0x800400")
    expect(data,0x353EA30,"mov rax, qword ptr [rip + 0x1fdef49]","ret")
    expect(data,0xB86960,"lea rax, [rip + 0x3f48599]","mov rax, qword ptr [rax]",
           "test rax, rax","je 0xb8697c","mov rdi, qword ptr [rax + 0x140]",
           "mov rax, qword ptr [rdi]","jmp qword ptr [rax + 0x78]","xor eax, eax","ret")
    expect(data,0x2F090C0,"mov rdi, qword ptr [rdi + 0x60]","mov rax, qword ptr [rdi]",
           "jmp qword ptr [rax + 0x40]")
    calls = {i.address:i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
             for i in DIS.disasm(data[STATUS:RESUME],STATUS) if i.mnemonic=="call"}
    check(calls==POLL_CALLS,"waiting calls")
    return dict(calls={hex(k):hex(v) if v else "virtual +0x18" for k,v in calls.items()},
                neutral=list(map(hex,sorted(calls.keys()-OPAQUE))),
                open_before_sample=list(map(hex,sorted(k for k in OPAQUE if k<SAMPLE))),
                open_after_query=list(map(hex,sorted(k for k in OPAQUE if k>QUERY))))


def precedes(edges,left,right):
    seen = set()
    work = [left]
    while work:
        event = work.pop()
        if event==right:
            return True
        if event not in seen:
            seen.add(event)
            work.extend(v for u,v in edges if u==event)
    return False


def chain(*events):
    return set(zip(events,events[1:]))


def cuts():
    """An arbitrary iteration, with earlier and later iterations summarized.

    Prefix and suffix refer to synchronous frontend accesses. For a
    prefix marker the writing instruction must already be issued. No
    argument about asynchronous descendants or a deferred operand kept
    by a returning caller follows from an unlock. 'visible' denotes a
    publication event, not a promise that the byte stays clear.
    """
    frontend = chain("earlier","pre","sample","query_lock","query_unlock","post","later")
    reader = chain("open_lock","open_unlock","clear","visible","close_unlock")
    base = frontend | reader
    early = base|{("query_unlock","open_lock")}
    late = base|{("close_unlock","query_lock")}
    read_from = base|chain("visible","exchange","sample")
    before = ("earlier","pre")
    after = ("post","later")
    for event in before:
        check(precedes(early,event,"clear"),"unpublished frontend prefix")
    for event in after:
        check(precedes(late,"visible",event) and precedes(read_from,"visible",event),
              "unpublished reader prefix")
    # Query ordering never establishes that its neighboring callbacks
    # are inside the critical section. The sample precedes lock acquisition.
    check(not precedes(early,"post","clear") and not precedes(late,"visible","sample")
          and not precedes(read_from,"visible","pre"),"unjustified order")
    return dict(early="Query unlock before reader opening lock orders all frontend stores "
                      "issued through that unlock before the clear.",
                late="Query lock after reader closing unlock orders subsequent frontend reads "
                     "after publication of the clear, but says nothing about the earlier sample.",
                read_from="A sample sourced by a later field exchange orders the following "
                          "frontend reads even if the closing lock has not yet been taken.")


def counterexample(order):
    """A possible ordering for *hypothetical* actions inside open calls.

    Reader is in state 1 throughout the two failed status tests. Place
    a marker inside the first iteration's post-query callback and a
    bit-sensitive read inside the next one. No actual such UI dispatch
    is assumed to be available. This tests the synchronization argument.
    """
    edges = chain("q0","read","publish","retry","sample","q1","observe")
    edges |= chain("open","clear","exchange","close","finish")
    edges |= {("q0","open"),("close","q1"),("retry","finish"),("exchange","sample")}
    check(set(order)=={p for pair in edges for p in pair} and len(order)==len(set(order))
          and all(order.index(a)<order.index(b) for a,b in edges),"invalid epoch witness")
    native = patched = 0x20000004
    for event in order:
        if event=="read":
            check(native==patched and native&0x20000000,"marker precondition")
            value = native|0x20000000
        elif event=="clear":
            native &= ~4
            patched &= ~4
        elif event=="publish":
            native = value
        elif event=="observe":
            return [native&4,patched&4]


def analyze(data):
    libraries(data)
    scratch(data)
    return dict(inline=inline(data),poll=poll(data),mutex=mutex(data),publication=publication(data),
                progress_ambiguity=identical_range(data))


def verify(stock,product):
    result = analyze(stock)
    check(analyze(product)==result,"changed frontend order")
    witness = ["q0","open","read","clear","publish","exchange","retry",
               "sample","close","q1","observe","finish"]
    check(counterexample(witness)==[4,0],"missing conditional example")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **result,order=cuts(),
                model_only=dict(events=witness,observed_bits=[4,0],
                                premise="Unknown post-query callbacks could perform a marker "
                                        "and an observation. Neither has been established."),
                assumptions=[
                    "Ordinary SysV dispatch from 0x171cbc1, valid private stack and TLS, "
                    "unmodified temporary descriptors and live non-null handles.",
                    "Stable node, allocator and progress pointers. Fresh private synchronous node. "
                    "No cancellation, replacement, reentrant use or exceptional exits.",
                    "Successful mutex operations on the same stable object and ordinary x86 memory.",
                    "Standard library calls without reentry. Live progress records, strings, TLS "
                    "and scheduler storage separate from the three definition rows.",
                    "The selected clear is synchronous inside this 0xbc7f80 invocation. "
                    "The later-exchange cut additionally needs the stated source of the load."],
                scope="Neutral means no direct or nested access to the three flags under these "
                      "assumptions. The ordering bounds cover the frontend thread only. No proof "
                      "that an opaque callback cannot overlap parsing or queue new work.")
