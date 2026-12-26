"""Conditional exclusion of four fixed modifier IDs in category diagnostics.

The registration helper first tries to reuse any matching token. The
stronger hypothesis "every registration allocates a dynamic ID" fails.
Use the joint table/operator suffix, not the final operator by itself.
"""
import hashlib
import io
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile


DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True
ROWS = {
    # token, literal, token constructor, row initializer, row registration
    280:(0x2B8C,0x3834C69,0x99CB37,0xE908BF,0xE908EA),
    284:(0x3847,0x3840913,0x9B22F0,0xE909EE,0xE90A19),
    597:(0x471A,0x3850E18,0x9CB331,0xE990B1,0xE990DF),
    598:(0x471B,0x3850E10,0x9CB34C,0xE9911B,0xE99149),
    599:(0x471D,0x3850E2E,0x9CB382,0xE99185,0xE991B3)}
FOUR = (284,597,598,599)
SEP = 0x3B223E8
TABLE = 0x47C7538


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def expect(data,pc,*ops):
    for op in ops:
        i = next(DIS.disasm(data[pc:pc+15],pc,1),None)
        check(i and (i.mnemonic+" "+i.op_str).strip()==op,(hex(pc),op))
        pc += i.size
    return pc


def literal(data,pc):
    end = data.find(b"\0",pc,pc+256)
    check(end>pc,"unterminated key")
    return data[pc:end].decode("ascii")


def fixed(data):
    result = {}
    for row,(token,name,pc,setup,call) in ROWS.items():
        expect(data,pc,f"lea rdx, [rip + {name-pc-7:#x}]","mov rbx, rdi",
               f"mov esi, {token:#x}","call 0x355a3e0")
        pos = expect(data,setup,f"mov edi, {token:#x}",f"mov esi, {row:#x}")
        # Follow the actual register pair until registration. No intervening
        # calls, branches, hidden string operations or partial redefinitions.
        for i in DIS.disasm(data[pos:call],pos):
            check(i.mnemonic in ("push","mov","xor") and
                  not any(i.reg_name(r) in ("rdi","rsi","edi","esi","di","si","dil","sil")
                          for r in i.regs_access()[1]),"changed token/ID pair")
            pos += i.size
        check(pos==call,"registration gap")
        expect(data,call,"call 0xea2e40")
        result[str(row)] = dict(token=hex(token),key=literal(data,name),register=hex(call))
    expect(data,0x355A3EB,"mov r14, rdx","mov ebp, esi","mov rbx, rdi",
           "mov byte ptr [rdi + 4], 0","mov qword ptr [rdi + 0x18], 0x100",
           "lea rax, [rip + 0xf8fc12]","mov qword ptr [rdi + 8], rax","lea r15, [rdi + 0x20]",
           "mov qword ptr [rdi + 0x10], r15","mov rdi, rdx","call 0x8016f0","mov r12, rax",
           "mov dword ptr [rbx], ebp","lea r13d, [rax + 1]","add eax, 0xffffff00",
           "cmp eax, 0x7ffffefe","ja 0x355a459")
    expect(data,0x355A459,"mov dword ptr [rbx + 0x1c], r13d","mov ebx, r12d","mov rdi, r15",
           "mov rsi, r14","mov rdx, rbx","call 0x801eb0","mov byte ptr [r15 + rbx], 0")
    # The temporary descriptor is at +0x38, so +0xc8 in its caller
    # is +0x90, the start of the token/index pair in the final table.
    expect(data,0xEA2E5E,"mov r14d, esi","mov r12d, edi")
    expect(data,0xEA2EFB,"lea rdi, [rsp + 0x38]","mov esi, r12d","mov edx, r14d",
           "mov rcx, qword ptr [rsp]","mov r8d, dword ptr [rsp + 0x120]","mov r9d, ebp",
           "push qword ptr [rsp + 0x150]","push r15","call 0xea4ea0","add rsp, 0x10",
           "mov rbp, qword ptr [rip + 0x392460a]","movsxd rax, r14d","imul rbx, rax, 0xb0")
    expect(data,0xEA4EB3,"mov dword ptr [rsp + 0x10], edx","mov dword ptr [rsp + 0xc], esi")
    expect(data,0xEA4EE4,"mov rbx, rdi")
    expect(data,0xEA5073,"mov eax, dword ptr [rsp + 0xc]","mov dword ptr [rbx + 0x90], eax",
           "mov eax, dword ptr [rsp + 0x10]","mov dword ptr [rbx + 0x94], eax")
    expect(data,0xEA2F6D,"movups xmm0, xmmword ptr [rsp + 0xc8]",
           "movups xmmword ptr [rbp + rbx + 0x90], xmm0")
    return result


def assignment(data):
    # For positive length, check index zero, then index i starting at
    # one. At the loop head RDX=table+0x90+176*i. A match decrements
    # the already advanced RCX, so the selected +0x94 is from that row.
    expect(data,0xE9E6C0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x48","mov ebp, r9d","mov dword ptr [rsp + 0xc], r8d",
           "mov dword ptr [rsp + 8], ecx","mov r13d, edx","mov r15, rsi","mov rbx, rdi",
           "mov rdi, rsi","mov esi, 1","call 0x354aad0","mov r12d, eax",
           "mov r14d, dword ptr [rip + 0x3928e4a]","test r14d, r14d","jle 0xe9e719",
           "mov rax, qword ptr [rip + 0x3928e32]","cmp dword ptr [rax + 0x90], r12d",
           "jne 0xe9e725","mov r15, rbp","mov bpl, 1","xor ecx, ecx","jmp 0xe9e76a",
           "mov qword ptr [rsp + 0x10], rbp","xor ebp, ebp","jmp 0xe9e80f",
           "lea rdx, [rax + 0x140]","mov ecx, 1","nop word ptr cs:[rax + rax]",
           "nop dword ptr [rax + rax]","cmp r14, rcx","je 0xe9e806","add rcx, 1",
           "lea rsi, [rdx + 0xb0]","cmp dword ptr [rdx], r12d","mov rdx, rsi","jne 0xe9e740",
           "mov r15, rbp","add rcx, -1","cmp rcx, r14","setb bpl","imul rcx, rcx, 0xb0",
           "mov edx, dword ptr [rax + rcx + 0x94]","mov dword ptr [rbx], edx",
           "mov edx, 0xffffff40","and edx, dword ptr [rax + rcx + 0xa8]")
    expect(data,0xE9E7D2,"or esi, edx","mov dword ptr [rax + rcx + 0xa8], esi",
           "mov dword ptr [rax + rcx + 0x98], r15d","mov edx, dword ptr [rsp + 0x90]",
           "mov dword ptr [rax + rcx + 0x9c], edx","mov rdx, qword ptr [rsp + 0xa0]",
           "mov qword ptr [rax + rcx + 0xa0], rdx","jmp 0xe9e8b4",
           "mov qword ptr [rsp + 0x10], rbp","seta bpl","mov dword ptr [rbx], r14d")
    expect(data,0xE9E868,"mov edi, r12d","mov esi, r14d","push rax",
           "push qword ptr [rsp + 0xa8]","push 1","push rbx","mov eax, dword ptr [rsp + 0xb0]",
           "push rax","push r10","push r11","push qword ptr [rsp + 0x48]","call 0xea2e40")
    expect(data,0xE9E8B4,"xor bpl, 1","mov eax, ebp")
    check(TABLE==0xE9E706+0x3928E32==0xEA2F2E+0x392460A and
          TABLE+12==0xE9E6FA+0x3928E4A,"registry identity")
    # Inspect the trie. The two child links select a sibling by byte
    # order, while +32 advances by one byte. Only a terminal on the last
    # byte returns the stored token. Fresh token allocation needs the
    # external invariant that the counters cannot reuse a live token.
    expect(data,0x354AC67,"mov rdi, r14","call 0x34b1ab0","mov rbx, qword ptr [rip + 0x1fd2e0a]",
           "test rbx, rbx","je 0x354acd2","mov rbp, rax","mov al, byte ptr [rax]",
           "movsx edi, al","call 0x802610","nop dword ptr [rax + rax]",
           "movsx edx, byte ptr [rbx + 8]","mov ecx, eax","sub ecx, edx","je 0x354acad",
           "xor edx, edx","test ecx, ecx","setg dl","mov rbx, qword ptr [rbx + rdx*8 + 0x10]",
           "test rbx, rbx","jne 0x354ac90","jmp 0x354acd2","mov al, byte ptr [rbp + 1]",
           "test al, al","je 0x354acc3","add rbp, 1","mov rbx, qword ptr [rbx + 0x20]",
           "test rbx, rbx","jne 0x354ac80","jmp 0x354acd2","mov rax, qword ptr [rbx]",
           "test rax, rax","je 0x354acd2","mov ebp, dword ptr [rax]","jmp 0x354ad78",
           "mov r12d, dword ptr [rip + 0x1fd2e23]","mov r15d, dword ptr [rip + 0x1fd2dfc]",
           "lea ebp, [r15 + r12]","add ebp, 1")
    expect(data,0x354AD78,"mov eax, ebp")
    return dict(hit="0xe9e778",miss="0xe9e80f",hit_flags="0xe9e7d4",registration="0xe9e889")


def suffixes(data):
    elf = ELFFile(io.BytesIO(data))
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    for pc,name in ((0x802610,"tolower"),(0x8016F0,"strlen"),(0x801EB0,"memcpy")):
        i = next(DIS.disasm(data[pc:pc+15],pc,1))
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + "),"PLT")
        check([(r["r_info_type"],symbols.get_symbol(r["r_info_sym"]).name)
               for r in plt.iter_relocations() if r["r_offset"]==pc+i.size+i.disp]==[(7,name)],name)
    words = ("cost","produces","upkeep","logistics","add","mult")
    slots = {0x46A2070+j*16:v for j,v in enumerate((0x38A6542,0x3922DE4,0x3922DEE,
                                                  0x39AA993,0x394E4C2,0x384D6E3))}
    relocs = struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
    check(sorted(r for r in relocs if r[0] in slots)==sorted((p,8,v) for p,v in slots.items())
          and tuple(literal(data,v) for v in slots.values())==words and literal(data,SEP)=="_",
          "economic suffix data")
    expect(data,0x274EC60,"cmp dil, 3","ja 0x274ec7a","movzx eax, dil","shl rax, 4",
           "lea rcx, [rip + 0x1f533fb]","mov rax, qword ptr [rax + rcx]","ret")
    expect(data,0x274ECC0,"cmp dil, 1","ja 0x274ecda","movzx eax, dil","shl rax, 4",
           "lea rcx, [rip + 0x1f533db]","mov rax, qword ptr [rax + rcx]","ret")
    # Scalar table totals restrict ADD differently from per-resource
    # vectors. Use the union for exclusion. MULT is actually enabled.
    expect(data,0x274ED20,"cmp dil, 1","ja 0x274ed3e","movzx eax, dil","shl rax, 4",
           "lea rcx, [rip + 0x1f5337b]","cmp byte ptr [rax + rcx + 9], 0","setne al","ret")
    check(0x274ED35+0x1F5337B==0x274ECD5+0x1F533DB==0x46A20B0 and
          0x274EC75+0x1F533FB==0x46A2070,"suffix table bases")
    section = next(s for s in elf.iter_sections()
                   if s["sh_addr"]<=0x46A20C9<s["sh_addr"]+s["sh_size"])
    check(data[0x46A20C9-section["sh_addr"]+section["sh_offset"]]==1,"MULT disabled")
    return ["_"+kind+"_"+op for kind in words[:4] for op in words[4:]]


def builders(data):
    # All four direct table indices select a gate for BL=0,1. A skipped
    # gate retains the previous slot, so induction requires a known base.
    for base,dests in ((0x39AA128,(0x2747F23,0x2747F40,0x2747F50,0x2747F60)),
                       (0x39AA138,(0x2748458,0x2748470,0x2748480,0x2748490))):
        check(tuple(base+j for j in struct.unpack_from("<4i",data,base))==dests,"table branch")
    expect(data,0x2747ED3,"mov r13b, 1","xor ebx, ebx","movzx eax, r14b",
           "mov qword ptr [rsp + 0xd0], rax","mov dword ptr [rsp + 0x4c], r14d",
           "jmp 0x2747f05","mov r14d, dword ptr [rsp + 0x4c]","mov ebx, 1","test r13b, 1",
           "mov r13d, 0","je 0x274820b","cmp r14b, 3","ja 0x2747ef0",
           "mov rax, qword ptr [rsp + 0xd0]","lea rcx, [rip + 0x126220e]",
           "movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax")
    expect(data,0x27483F0,"mov r14d, edx","mov r13b, 1","xor ebx, ebx","movzx ecx, r14b",
           "lea rdx, [rip + 0x1261d35]","mov qword ptr [rsp + 0xb8], rcx",
           "mov dword ptr [rsp + 0x4c], r14d","jmp 0x2748449")
    expect(data,0x2748420,"mov r14d, dword ptr [rsp + 0x4c]","mov rcx, qword ptr [rsp + 0xb8]",
           "lea rdx, [rip + 0x1261d04]","mov ebx, 1","test r13b, 1","mov r13d, 0",
           "je 0x274872b","cmp r14b, 3","ja 0x2748434","movsxd rax, dword ptr [rdx + rcx*4]",
           "add rax, rdx","jmp rax")
    # Mask 0x100 in the second lane permits the cost/mult arm. This
    # matters for a conditional fixed-row counterexample below.
    expect(data,0x2747E33,"movd xmm0, edi","pshufd xmm0, xmm0, 0",
           "movdqa xmm1, xmmword ptr [rip + 0x12621fc]","pand xmm1, xmm0",
           "pand xmm0, xmmword ptr [rip + 0x1262200]","pxor xmm2, xmm2","pcmpeqd xmm0, xmm2",
           "pcmpeqd xmm1, xmm2","packssdw xmm1, xmm0","packsswb xmm1, xmm1","pmovmskb ecx, xmm1")
    check(struct.unpack_from("<I",data,0x2747E44+0x12621FC+4)==(256,),"cost multiplier mask")
    expect(data,0x2747EAD,"mov dword ptr [rsp + 0x48], ecx","and cl, 2","shr cl, 1",
           "mov byte ptr [rsp + 8], cl")
    expect(data,0x2747F23,"cmp bl, 1","jne 0x2747f6e","cmp byte ptr [rsp + 8], 0",
           "jne 0x2747ef0","jmp 0x2747fa0")
    expect(data,0x2747FA0,"movzx r15d, bl","mov edi, r15d","call 0x274ed20","test al, al",
           "je 0x2747ef0")
    for delta in (0,0x520):
        row = bool(delta)
        expect(data,0x2747E19+delta,f"mov qword ptr [rsp + {0xc8 if row else 0xc0:#x}], r8",
               f"mov qword ptr [rsp + {0xd0 if row else 0xc8:#x}], rcx")
        start = 0x27484D0 if row else 0x2747FB4
        pos = expect(data,start,"lea rdi, [rsp + 0x10]",
                     f"mov rsi, qword ptr [rsp + {0xd0 if row else 0xc8:#x}]",
                     f"lea rdx, [rip + {SEP-start-20:#x}]","call 0x973350")
        if row:
            pos = expect(data,pos,"movzx r15d, bl")
        shift = 0x520 if row else 0
        expect(data,pos,"mov edi, r15d","call 0x274ecc0","movdqu xmm0, xmmword ptr [rsp + 0x10]",
               "movdqa xmmword ptr [rsp + 0x50], xmm0","mov qword ptr [rsp + 0x60], r12",
               "mov rcx, qword ptr [rsp + 0x20]","lea rbp, [rsp + 0x30]","cmp rcx, rbp",
               f"je {0x2748006+shift:#x}","mov qword ptr [rsp + 0x60], rcx",
               "mov rcx, qword ptr [rsp + 0x30]","mov qword ptr [rsp + 0x70], rcx",
               f"jmp {0x2748011+shift:#x}","movdqu xmm0, xmmword ptr [rbp]",
               "movdqu xmmword ptr [r12], xmm0","mov rcx, qword ptr [rsp + 0x28]",
               "mov qword ptr [rsp + 0x68], rcx","mov qword ptr [rsp + 0x20], rbp",
               "mov qword ptr [rsp + 0x28], 0","mov byte ptr [rsp + 0x30], 0",
               "lea rdi, [rsp + 0x50]","mov rsi, rax","call 0x34b1da0","mov r14, r12",
               "mov rsi, qword ptr [rsp + 0x20]","cmp rsi, rbp",f"je {0x274805b+shift:#x}",
               "mov rdx, qword ptr [rsp + 0x30]","add rdx, 1","lea rdi, [rsp + 0x10]",
               "call 0x34a1470","mov edi, r15d","call 0x274ecf0",
               f"mov rcx, qword ptr [rsp + {0xc8 if row else 0xc0:#x}]","lea r12, [rcx + rbx*4]",
               "movzx edx, al","movzx ecx, byte ptr [rsp + 0xf]","mov rdi, r12",
               "lea rsi, [rsp + 0x50]","xor r8d, r8d","mov r9d, 2","push 0",
               f"lea rax, [rip + {0x13af54f-shift:#x}]","push qword ptr [rax]","push 0",
               f"push qword ptr [rsp + {0xd8 if row else 0xd0:#x}]","push 0","push 0",
               "call 0xe9e6c0","add rsp, 0x30","test al, al",f"je {0x27481e2+shift:#x}")


def categories(data):
    expect(data,0x27430F8,"movups xmmword ptr [rbx + 0xd8], xmm0",
           "movaps xmm1, xmmword ptr [rip + 0x111475a]","movups xmmword ptr [rbx + 0xe8], xmm1",
           "movups xmmword ptr [rbx + 0xf8], xmm1")
    check(struct.unpack_from("<4I",data,0x3857860)==(607,)*4,"initial IDs")
    expect(data,0x2743F90,"movaps xmm0, xmmword ptr [rip + 0x11138c9]","nop word ptr [rax + rax]",
           "mov rcx, qword ptr [r12 + 0xd8]","cdqe","shl rax, 5","movups xmmword ptr [rcx + rax], xmm0",
           "movups xmmword ptr [rcx + rax + 0x10], xmm0","mov eax, dword ptr [r12 + 0xe4]",
           "add eax, 1","mov dword ptr [r12 + 0xe4], eax","cmp eax, ebp","jl 0x2743fa0")
    expect(data,0x2743FF0,"mov rax, qword ptr [r13 + 0x40]","mov rsi, qword ptr [rax + rbp*4]",
           "mov rdx, qword ptr [r12 + 0xd8]","add rdx, rbx","mov rdi, r12","call 0x27443d0",
           "add rbx, 0x20","add rbp, 2","cmp r14, rbx","jne 0x2743ff0")
    expect(data,0x27443DD,"mov r14, rdx")
    expect(data,0x27444A5,"lea rdx, [rsp + 0x30]","mov r8, rsp","mov rcx, r14","call 0x2745cf0")
    expect(data,0x2744069,"lea rdx, [r12 + 0x10]","add r12, 0xe8","mov r8, rsp",
           "mov rcx, r12","call 0x27459b0")
    for d,fn in ((0,0x2747E00),(0x340,0x2748320)):
        expect(data,0x27459C9+d,"mov rbx, rcx","mov qword ptr [rsp + 0xc0], rdx")
        expect(data,0x27459E9+d,"xor ebp, ebp","lea r14, [rsp + 0x10]","lea r15, [rsp + 0x50]",
               f"jmp {0x2745a12+d:#x}","nop word ptr [rax + rax]","add rbp, 1","add rbx, 8",
               "cmp rbp, 4",f"je {0x2745bf1+d:#x}","mov rdi, r14","mov rsi, qword ptr [rsp + 0xc0]",
               f"lea rdx, [rip + {SEP-0x2745a24-d:#x}]","call 0x973350","movzx edi, bpl",
               "call 0x274ec60","movups xmm0, xmmword ptr [rsp + 0x10]",
               "movaps xmmword ptr [rsp + 0x50], xmm0")
        expect(data,0x2745A95+d,"mov rdi, r15","mov rsi, rax","call 0x34b1da0")
        expect(data,0x2745B93+d,"movzx edx, bpl","mov edi, dword ptr [rsp + 0x48]",
               "mov esi, dword ptr [rsp + 0x4c]","mov rcx, r15","mov r8, rbx","mov r9, r14",
               f"call {fn:#x}")
    expect(data,0x2745157,"movabs rax, 0x25f0000025f","mov qword ptr [rbx + 0x120], rax")
    expect(data,0x27451D0,"mov dword ptr [rdi + 0x54], 0","movabs rax, 0x25f0000025f",
           "mov qword ptr [rdi + 0x120], rax","ret")
    for n in range(4):
        off = 0 if not n else (n-1)*0xe50
        arg = "xor edi, edi" if not n else f"mov edi, {n}"
        mode = "xor edx, edx" if not n else f"mov edx, {n}"
        append,out,init,sep,tail,slot = (
            (0x2747381,0x2747440,0x2747551,0x27476CA,0x2747747,0x2747918) if not n
            else (0x2748BF7,0x2748CB6,0x2748DCA,0x2748F4A,0x2748FD7,0x27491A8))
        lead = (0x27472F4 if not n else 0x2748B67)+off
        expect(data,lead,f"lea rdx, [rip + {SEP-lead-7:#x}]","lea rdi, [rsp + 0x10]",
               "mov qword ptr [rsp + 0x100], rbx","mov rsi, rbx","call 0x973350",arg,"call 0x274ec60")
        for pc in (append+off,tail+off):
            expect(data,pc,"lea rdi, [rsp + 0x80]","mov rsi, rax","call 0x34b1da0")
        expect(data,out+off,"lea r8, [rbp + 0x120]","movzx eax, r14b","mov dword ptr [rsp + 0xec], eax",
               "mov dword ptr [rsp], eax","lea rcx, [rsp + 0x80]","lea r9, [rsp + 0x10]",
               "mov edi, dword ptr [rsp + 0xb0]","mov esi, dword ptr [rsp + 0xb4]",mode,"call 0x2747e00")
        expect(data,init+off,"movabs rcx, 0x25f0000025f")
        expect(data,init+off+(15 if not n else 22),"mov rdx, qword ptr [rbp + 0x48]",
               "cdqe","mov qword ptr [rdx + rax*8], rcx","mov eax, dword ptr [rbp + 0x54]")
        expect(data,sep+off,f"lea rsi, [rip + {SEP-sep-off-7:#x}]","call 0x34b1da0",arg,"call 0x274ec60")
        expect(data,slot+off,"mov r8, qword ptr [rbp + 0x48]","add r8, rbx",
               "mov eax, dword ptr [rsp + 0xec]","mov dword ptr [rsp], eax",
               "mov edi, dword ptr [rsp + 0xb0]","mov esi, dword ptr [rsp + 0xb4]",mode,
               "lea rcx, [rsp + 0x80]","lea r9, [rsp + 0x10]","call 0x2748320")


def diagnostics(data):
    expect(data,0x274464D,"lea rdx, [r14*8]","add rdx, qword ptr [rdi + 0xd8]")
    expect(data,0x2744861,"mov rsi, qword ptr [rbx + 0xd8]","neg rcx","lea r8, [rsi + rdx*8]",
           "add r8, 4")
    expect(data,0x2744A74,"mov r13, qword ptr [rax]","imul r15, r14, 0x128",
           "mov ebx, dword ptr [r13 + r15 + 0x54]","test ebx, ebx","jle 0x2744c47",
           "mov rcx, qword ptr [r13 + r15 + 0x48]")
    tests = []
    for pc,reg,addr,site,base,index in (
            (0x2744680,"rbx","rsi",0x27446B0,"r8","rsi"),
            (0x274481D,"rcx","rdi + rdx*8 + 0xec",0x2744839,"rax","rcx"),
            (0x2744890,"rdi","rsi",0x27448B4,"rax","rsi"),
            (0x2744AB0,"rbp","rcx + rsi*8 - 8",0x2744AE0,"rdx","rdi"),
            (0x2744C47,"rax","r13 + r15 + 0x124",0x2744C5E,"rcx","rax"),
            (0x2744CA0,"rbp","rcx + rsi*8 - 4",0x2744CD0,"rdx","rdi")):
        expect(data,pc,f"movsxd {reg}, dword ptr [{addr}]",f"cmp {reg}, 0x25f")
        expect(data,site,f"imul {index}, {reg}, 0xb0",f"test byte ptr [{base} + {index} + 0xa9], 1")
        tests.append(hex(site+7))
    return tests


def analyze(data):
    rows = fixed(data)
    endings = suffixes(data)
    builders(data)
    categories(data)
    check(all(not rows[str(i)]["key"].endswith(tuple(endings)) for i in FOUR),"fixed suffix")
    check("tradition"+endings[1]==rows["280"]["key"],"reuse example")
    return dict(rows=rows,endings=endings,assignment=assignment(data),tests=diagnostics(data))


def verify(stock,product):
    result = analyze(stock)
    check(result==analyze(product),"different category generation")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **result,excluded=list(FOUR),
                conditional_example="A category named tradition with mask 0x100 can generate "
                    "tradition_cost_mult. With its fixed token present this selects 280. "
                    "No claim of such a live category or diagnostic invocation.",
                premises=["Valid sentinel initialization or previously proved slots. Only the checked "
                          "generation paths assign them, including after reuse and copying.",
                          "Normal complete string concatenation, no embedded NULs, valid inputs "
                          "and intact temporaries. Table and operation indices stay in range.",
                          "Faithful case-folded token trie, no aliases, no token reuse. Every live "
                          "row carries its own index, fixed rows retain their original tokens.",
                          "Registry count at least 607. A miss stores the old count, potentially 607."],
                scope="Conditional suffix exclusion. Does not prove every valid category is created "
                      "this way or every non-sentinel ID exceeds 607.")
