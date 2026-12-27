"""Machine-level premises for the hidden-event flag and choice transition."""
if __package__:
    from .random_contract import check,expect,decode,trigger_table
    from .random_event_fixture import BASE
else:
    from random_contract import check,expect,decode,trigger_table
    from random_event_fixture import BASE

HAS,SET,REMOVE = 0x4735D20,0x46AB0D0,0x46AB410
GAME = 0x4ACF698


def flag_entry(data):
    i = decode(data,0x2D7F2F0)
    if i.mnemonic == "cmp":
        return None
    check(i.mnemonic == "jmp" and i.operands[0].imm in (0x38296d0,0x3829710,0x3829730,0x3829878), "flag loop")
    return i.operands[0].imm


def flag_leaf(data,g,modified,stock=None):
    # The common wrapper, zero-mask validation and the parent dispatch
    # paths are independently checked by random_contract.logic().
    for off,pc in ((0x10,0x1248F30),(0x20,0x2D7F290),(0x78,0x2D95130),
                   (0xc0,0x1249A50),(0x100,0x2D95140)):
        check(g.get(BASE+HAS+off)==BASE+pc,"flag dispatch",hex(off))
    delta = HAS-0x44E9A10
    index = ((delta*0xf75df30d)&0xffffffff)>>24
    word_group=None
    if modified and flag_entry(data) is None:
        # A validated Z product retains the old dispatch and scalar head.
        # Its only new edge here follows an unsuccessful comparison.
        from .flag_page_layout import TARGETS
        from patcher import build
        digest=build.digest(data)
        word_group,=[int(k[1:]) for k,(_,expected) in TARGETS.items() if digest==expected]
    if modified and word_group is None:
        check(delta<=0x2dc528 and g.get(BASE+trigger_table(data)+4*index,4)==delta,"flag slot")
    expect(data,0x2D95130,"xor eax, eax","ret")
    expect(data,0x2D95140,"lea rcx, [rip + 0x1d3a551]","mov eax, 0x290",
           "add rax, qword ptr [rcx]","ret")
    check(0x2D95147+0x1D3A551==GAME,"flag table")
    expect(data,0x2D7F290,"push r15","push r14","push rbx","mov r14, rsi","mov r15, rdi",
           "cmp qword ptr [rdi + 0x230], 0","je 0x2d7f2c9")
    expect(data,0x2D7F2C9,"movzx ebx, word ptr [r15 + 0x210]","mov rax, qword ptr [r15]",
           "mov rdi, r15","mov rsi, r14","call qword ptr [rax + 0x100]",
           "mov ecx, dword ptr [rax + 0x1c]","test ecx, ecx","jle 0x2d7f2ff",
           "mov rdx, qword ptr [rax + 0x10]","xor eax, eax","nop dword ptr [rax]")
    scalar = ("cmp word ptr [rdx + rax*2], bx","je 0x2d7f307","add rax, 1","cmp rcx, rax")
    if word_group is not None:
        expect(data,0x2D7F2F0,*scalar,"jne 0x2d7f313")
        expect(data,0x2D7F313,"jmp 0x3829c00")
    elif modified and decode(data,flag_entry(data)).op_str in ("rcx, 8", "rcx, 9"):
        from . import random_contract as rng, search
        search.serial_loop(rng.DIS, stock, data, rng.patch.SITES["flag"])
    elif modified:
        entry = flag_entry(data)
        tail = entry + 0x3c
        # If the first k entries have no match, the next group is read
        # only when k+8<=n. A nonzero mask retries at k, preserving the
        # first matching index even when several lanes match.
        expect(data,entry,"cmp ecx, 8",f"jb {tail:#x}","movd xmm0, ebx",
               "pshuflw xmm0, xmm0, 0","pshufd xmm0, xmm0, 0",
               "movdqu xmm1, xmmword ptr [rdx + rax*2]","pcmpeqw xmm1, xmm0",
               "pmovmskb r10d, xmm1","test r10d, r10d",f"jne {tail:#x}",
               "add rax, 8","lea r10, [rax + 8]","cmp r10, rcx",f"jbe {entry+0x13:#x}",
               "cmp rcx, rax","je 0x2d7f2ff",*scalar,f"jne {tail:#x}","jmp 0x2d7f2ff")
    else:
        expect(data,0x2D7F2F0,*scalar,"jne 0x2d7f2f0")
    epilogue = ("pop rbx","pop r14","pop r15","ret")
    expect(data,0x2D7F2FF,"xor eax, eax",*epilogue,"cmp eax, -1","setne al",*epilogue)
    return dict(table=hex(HAS),key_slot=index,getter="0x2d95140",field="game+0x290",
                literal="trigger+0x210",guard="trigger+0x230 == 0",lanes=word_group or 8)


def effects(data,g):
    for vt,body,mask,getter in ((SET,0x28B8CB0,0x28E0410,0x28E0420),
                                (REMOVE,0x28B8FF0,0x28E0990,0x28E09A0)):
        for off,pc in ((0x58,0x163FE40),(0x60,body),(0x90,mask),(0xc0,0x1640920),(0x100,getter)):
            check(g.get(BASE+vt+off)==BASE+pc,"flag effect dispatch",hex(vt),hex(off))
        expect(data,mask,"xor eax, eax","ret")
        expect(data,getter,"push rax",f"lea rax, [rip + {GAME-getter:#x}]",
               "cmp byte ptr [rax], 0",f"jne {getter+0x30:#x}")
        expect(data,getter+0x30,f"lea rcx, [rip + {GAME-getter-0x37:#x}]","mov eax, 0x290",
               "add rax, qword ptr [rcx]","pop rcx","ret")
        expect(data,body,"push rbp","push r14","push rbx","mov r14, rsi","mov rbx, rdi",
               "cmp qword ptr [rdi + 0xd8], 0",f"je {body+0x32:#x}")
        expect(data,body+0x32,"movzx ebp, word ptr [rbx + 0xb8]","mov rax, qword ptr [rbx]",
               "mov rdi, rbx","mov rsi, r14","call qword ptr [rax + 0x100]")
    check(g.get(BASE+GAME+8,1)==1 and g.get(BASE+0x551B2C0,1)==0,"effect environment")
    expect(data,0x163FF40,"mov rax, qword ptr [r15 + 0x10]","mov rbx, qword ptr [rax + r13*8]",
           "movzx ecx, byte ptr [r15 + 0x90]","mov rax, qword ptr [r15 + 0xb0]",
           "test cl, cl","jne 0x163ff80","test rax, rax","jne 0x163ff80",
           "mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14","call qword ptr [rax + 0x58]")
    expect(data,0x163FE90,"xor ebx, ebx","mov rax, qword ptr [r15]","mov rdi, r15","mov rsi, r14",
           "call qword ptr [rax + 0xc0]","test al, al","je 0x163feb1","mov rax, qword ptr [r15]",
           "mov rdi, r15","mov rsi, r14","call qword ptr [rax + 0x60]","test rbx, rbx","je 0x163fed1")
    expect(data,0x1640932,"mov rax, qword ptr [rdi]","call qword ptr [rax + 0x90]",
           "mov r15, rax","mov rdi, r14","mov rsi, rax","call 0x1038ee0",
           "mov bpl, 1","test al, al","jne 0x1640a51")
    expect(data,0x1640A51,"mov eax, ebp","add rsp, 0x70","pop rbx","pop r12","pop r14",
           "pop r15","pop rbp","ret")
    expect(data,0x28B8CF8,"lea rcx, [rip + 0x2216999]","mov edx, 0xc0","add rdx, qword ptr [rcx]",
           "mov rdi, rax","mov esi, ebp","mov ecx, 0xffffffff","xor r8d, r8d",
           "pop rbx","pop r14","pop rbp","jmp 0x2ef7200")
    check(0x28B8CFF+0x2216999==GAME,"date pointer")
    expect(data,0x28B9038,"mov rdi, rax","mov esi, ebp","pop rbx","pop r14","pop rbp","jmp 0x2ef72e0")


def writes(data):
    expect(data,0x2EF7200,"push r14","push rbx","push rax","mov eax, esi","mov word ptr [rsp], ax",
           "mov dword ptr [rsp + 4], ecx","cmp ax, -1","je 0x2ef727b","mov r14, rdx","mov rbx, rdi",
           "mov esi, dword ptr [rdi + 0x1c]","test esi, esi","jle 0x2ef7283",
           "mov rdx, qword ptr [rbx + 0x10]","xor ecx, ecx","nop word ptr [rax + rax]",
           "cmp word ptr [rdx + rcx*2], ax","je 0x2ef7241","add rcx, 1","cmp rcx, rsi",
           "jne 0x2ef7230","jmp 0x2ef7283","test ecx, 0x80000000","jne 0x2ef7283",
           "mov rdx, qword ptr [rbx + 0x28]","mov eax, ecx","cmp r8d, 1","jne 0x2ef72ba")
    finish = ("add rsp, 8","pop rbx","pop r14","ret")
    expect(data,0x2EF727B,*finish,"lea rdi, [rbx + 8]","mov rdx, rsp","call 0x2ef8000",
           "lea rdi, [rbx + 0x20]","mov esi, dword ptr [rbx + 0x34]","mov rdx, r14","call 0x2ef81a0",
           "mov esi, dword ptr [rbx + 0x4c]","add rbx, 0x38","lea rdx, [rsp + 4]","mov rdi, rbx",
           "call 0x9f39e0",*finish,"mov ecx, dword ptr [r14]","mov dword ptr [rdx + rax*4], ecx",
           "mov ecx, dword ptr [rsp + 4]","mov rdx, qword ptr [rbx + 0x40]",
           "mov dword ptr [rdx + rax*4], ecx",*finish)
    # The call passes index == old length. With spare capacity this
    # selects append and skips the subsequent rotation in every helper.
    prologue = ("push rbp","push r15","push r14","push r13","push r12","push rbx","push rax")
    epilogue = ("add rsp, 8","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    expect(data,0x2EF8000,*prologue,"mov r14, rdx","mov ebp, esi","mov r13, rdi",
           "movsxd r15, dword ptr [rdi + 0x14]","cmp r15d, dword ptr [rdi + 0x10]","jne 0x2ef80b0")
    expect(data,0x2EF80B0,"mov rbx, qword ptr [r13 + 8]","movzx eax, word ptr [r14]",
           "mov word ptr [rbx + r15*2], ax","lea eax, [r15 + 1]","mov dword ptr [r13 + 0x14], eax",
           "movsxd r8, ebp","lea rax, [rbx + r8*2]","lea rcx, [rbx + r15*2]","cmp rax, rcx","je 0x2ef818a")
    expect(data,0x2EF818A,"lea rax, [rbx + r8*2]",*epilogue)
    for entry,at,end in ((0x2EF81A0,0x2EF8253,0x2EF8326),(0x9F39E0,0x9F3A93,0x9F3B66)):
        expect(data,entry,*prologue,"mov r15, rdx","mov r14d, esi","mov rbp, rdi",
               "movsxd r13, dword ptr [rdi + 0x14]","cmp r13d, dword ptr [rdi + 0x10]",f"jne {at:#x}")
        expect(data,at,"mov rbx, qword ptr [rbp + 8]","mov eax, dword ptr [r15]",
               "mov dword ptr [rbx + r13*4], eax","movsxd rcx, dword ptr [rbp + 0x14]",
               "lea r8, [rcx + 1]","mov dword ptr [rbp + 0x14], r8d","movsxd r15, r14d",
               "lea rdx, [rbx + r15*4]","lea rcx, [rbx + rcx*4]","cmp rdx, rcx",f"je {end:#x}")
        expect(data,end,"lea rax, [rbx + r15*4]",*epilogue)
    expect(data,0x2EF72E0,"mov ecx, dword ptr [rdi + 0x1c]","test ecx, ecx","jle 0x2ef72ff",
           "mov rdx, qword ptr [rdi + 0x10]","xor eax, eax","nop dword ptr [rax]",
           "cmp word ptr [rdx + rax*2], si","je 0x2ef7300","add rax, 1","cmp rcx, rax",
           "jne 0x2ef72f0","ret","test eax, 0x80000000","jne 0x2ef72ff","movsxd rsi, ecx",
           "add ecx, -1","movzx esi, word ptr [rdx + rsi*2 - 2]","mov word ptr [rdx + rax*2], si",
           "mov dword ptr [rdi + 0x1c], ecx","mov rcx, qword ptr [rdi + 0x28]",
           "movsxd rdx, dword ptr [rdi + 0x34]","mov edx, dword ptr [rcx + rdx*4 - 4]",
           "mov dword ptr [rcx + rax*4], edx","mov ecx, dword ptr [rdi + 0x34]",
           "test ecx, ecx","je 0x2ef7335","add ecx, -1","mov dword ptr [rdi + 0x34], ecx",
           "mov rcx, qword ptr [rdi + 0x40]","movsxd rdx, dword ptr [rdi + 0x4c]",
           "mov edx, dword ptr [rcx + rdx*4 - 4]","mov dword ptr [rcx + rax*4], edx",
           "mov eax, dword ptr [rdi + 0x4c]","test eax, eax","je 0x2ef72ff",
           "add eax, -1","mov dword ptr [rdi + 0x4c], eax","ret")
    return dict(set_entry="0x2ef7200",remove_entry="0x2ef72e0",sizes=[2,4,4],
                columns=["flag","date","duration"],append_order=["element","length"],
                deletion="move last to first match and decrement each column length")


def eligibility(data):
    """Non-exclusive options without a special gate. The common
    predicate dispatch runs at +0x160, then at +0x2f0 only on success.
    """
    expect(data,0x16B4F75,"mov qword ptr [rsp], rbx","mov r13d, dword ptr [r12 + 0x14]",
           "test r13d, r13d","jle 0x16b4fe0","xor r14d, r14d","movzx ebp, bpl",
           "jmp 0x16b4f99","nop dword ptr [rax]","add r14, 1","cmp r14, r13","je 0x16b4fe0",
           "mov rax, qword ptr [r12 + 8]","mov rcx, r14","shl rcx, 4","mov rbx, qword ptr [rax + rcx]",
           "mov rdi, rbx","mov rsi, qword ptr [rsp]","mov edx, ebp","mov ecx, 1","call 0x16bc0c0",
           "test al, al","je 0x16b4f90","mov rax, qword ptr [r15]","mov rax, qword ptr [rax]",
           "mov byte ptr [rax + r14], 1","mov rsi, qword ptr [r15 + 0x10]","mov rdi, rbx",
           "call 0x16ba880","mov rcx, qword ptr [r15 + 8]","add qword ptr [rcx], rax","jmp 0x16b4f90")
    expect(data,0x16BC0C0,"push r14","push rbx","push rax","mov r14, rsi","mov rbx, rdi",
           "call 0x16bb5d0","test al, al","je 0x16bc0e5","mov rdi, rbx","mov rsi, r14",
           "add rsp, 8","pop rbx","pop r14","jmp 0x16bc0f0","xor eax, eax","add rsp, 8",
           "pop rbx","pop r14","ret")
    expect(data,0x16BB89B,"add rbx, 0x160","mov rdi, rbx","mov rsi, r14",
           "call 0x1249000","jmp 0x16bba5f")
    expect(data,0x16BC312,"mov rdi, qword ptr [r15 + 0x50]","test rdi, rdi","je 0x16bc327")
    expect(data,0x16BC327,"add r15, 0x2f0","mov rdi, r15","mov rsi, r14","call 0x1249000")
    expect(data,0x1249000,"mov rax, qword ptr [rdi]","mov rax, qword ptr [rax + 0x10]","jmp rax")
    expect(data,0x16B3B10,"call 0x16b4f10","lea rax, [rip + 0x2443ac4]",
           "mov rcx, qword ptr [rbp - 0x100]","cmp rcx, qword ptr [rax]","jle 0x16b3eaf",
           "movabs rax, 0xffffac1d29dc725c","movabs rdx, 0xffff583a53b8e4b9","add rax, rcx",
           "movabs rsi, 0x29f16b11c6d1e109","cmp rax, rdx","jae 0x16b3ef7")
    expect(data,0x16B3EF2,"jmp 0x16b40af")
    expect(data,0x16B40AF,"mov rdi, qword ptr [rbp - 0x48]","mov rsi, qword ptr [rbp - 0x38]",
           "call 0x1693c60","mov r13, qword ptr [rbp - 0x90]","mov r14b, byte ptr [rbp - 0x88]",
           "mov r15b, byte ptr [rbp - 0x29]","mov r12d, eax")
    expect(data,0x1693CC0,"mov rax, qword ptr [r14 + 0x628]","mov rdi, qword ptr [rax + rbx]",
           "mov rsi, r15","mov edx, 1","mov ecx, 1","call 0x16bc0c0","test al, al",
           "jne 0x1693cef","add ebp, -1","add rbx, 0x10","cmp r12, rbx","jne 0x1693cc0",
           "jmp 0x1693cf4","cmp ebp, 1","jne 0x1693d39")
    expect(data,0x1693CBB,"xor ebx, ebx","xor ebp, ebp","nop")
    expect(data,0x1693D25,"mov ebp, 0xffffffff","mov eax, ebp","add rsp, 0x10","pop rbx",
           "pop r12","pop r14","pop r15","pop rbp","ret","neg ebp","jmp 0x1693d2a")
    expect(data,0x16B40D1,"mov rax, qword ptr [rbp - 0x38]","lea rbx, [rax + 0x68]","mov rdi, rbx",
           "call 0x348d280","mov rdi, rbx","mov esi, eax","xor edx, edx","call 0x348d190",
           "test r12d, r12d","js 0x16b410c","mov rdi, qword ptr [rbp - 0x48]",
           "mov rsi, qword ptr [rbp - 0x38]","mov edx, r12d","mov rcx, qword ptr [rbp - 0xa8]",
           "xor r8d, r8d","call 0x1698700")


def weight(data,g):
    """For stable nonnegative eligible weights summing to 100000, a
    contribution is floor(raw/1000), without enumerating the inputs."""
    expect(data,0x16B3EF7,"movabs rdx, 0xa3d70a3d70a3d70b","mov rax, rcx","imul rdx",
           "add rdx, rcx","mov rax, rdx","shr rax, 0x3f","sar rdx, 6","add rdx, rax",
           "mov qword ptr [rbp - 0xb8], rdx","lea rdi, [rip + 0x225b5d6]","mov esi, 0x46f",
           "call 0x2f018c0","movsxd rsi, dword ptr [r12 + 0x634]","test rsi, rsi",
           "jle 0x16b40af","mov ecx, eax","mov rdi, qword ptr [rbp - 0xb8]",
           "mov rax, rdi","movabs rdx, 0x29f16b11c6d1e109","imul rdx",
           "test rdi, rdi","je 0x16b408b","movsxd r14, ecx","imul rax, r14, 0x51eb851f",
           "mov rcx, rax","shr rcx, 0x3f","sar rax, 0x25","add eax, ecx","imul eax, eax, 0x64",
           "sub r14d, eax","mov rax, rdi","neg rax","cmovs rax, rdi","shr rax, 0xa",
           "cmp rax, 0x9502f8","jbe 0x16b43fe")
    expect(data,0x16B43FE,"xor ebx, ebx","xor r12d, r12d","xor r15d, r15d","jmp 0x16b447c",
           "imul rax, rcx, 0x186a0","mov rcx, rax","mov rsi, qword ptr [rbp - 0xb8]",
           "or rcx, rsi","shr rcx, 0x20","mov r13, qword ptr [rbp - 0x90]","je 0x16b4511",
           "cqo","idiv rsi","mov rsi, rax","mov rax, rsi","movabs rcx, 0x29f16b11c6d1e109",
           "imul rcx","mov rax, rdx","shr rax, 0x3f","shr rdx, 0xe","add edx, eax",
           "add r15d, edx","cmp r14d, r15d","jle 0x16b459a","mov rax, qword ptr [rbp - 0x48]",
           "mov esi, dword ptr [rax + 0x634]","add r12, 1","movsxd rax, esi","add rbx, 0x10",
           "cmp r12, rax","jge 0x16b40af","mov rax, qword ptr [rbp - 0xf8]",
           "cmp byte ptr [rax + r12], 0","je 0x16b4468","mov rax, qword ptr [rbp - 0x48]",
           "mov rax, qword ptr [rax + 0x628]","mov rdi, qword ptr [rax + rbx]",
           "mov rsi, qword ptr [rbp - 0x38]","call 0x16ba880","mov rcx, rax",
           "movabs rax, 0xffffac1d29dc725c","add rax, rcx","movabs rdx, 0xffff583a53b8e4b9",
           "cmp rax, rdx","jae 0x16b4408")
    expect(data,0x16B4511,"xor edx, edx","div esi","mov esi, eax","jmp 0x16b4435")
    expect(data,0x16B459A,"mov r14b, byte ptr [rbp - 0x88]","mov r15b, byte ptr [rbp - 0x29]",
           "jmp 0x16b40d1")
    total = 100000
    check(g.get(BASE+0x16B3B1C+0x2443AC4)==0,"weight lower bound")
    check(0xffff583a53b8e4b9<=0xffffac1d29dc725c<(1<<64)-total,"small-weight guard")
    high = ((0xa3d70a3d70a3d70b-(1<<64))*total>>64)+total
    divisor = high>>6
    check(high>=0 and divisor==1000 and divisor>>10<=0x9502f8 and total*total<1<<63 and
          total*total//divisor<1<<32,"divisor")
    # z = 100000*q + r with 0<=r<=99999 and 0<=q<=100. The top
    # 64 bits shifted by 14 produce exactly q throughout this range.
    factor = 0x29f16b11c6d1e109
    excess = total*factor-(1<<78)
    check(0<=excess and 100*excess+99999*factor<1<<78,"choice scaling")
    return dict(total=total,divisor=divisor,excess=excess,contribution="floor(weight / 1000)",
                decision="first eligible prefix with roll <= cumulative contribution, else retry")


def verify(data,g,modified,stock=None):
    leaf = flag_leaf(data,g,modified,stock)
    effects(data,g)
    eligibility(data)
    return dict(leaf=leaf,writes=writes(data),weights=weight(data,g))
