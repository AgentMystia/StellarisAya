"""Bind the other arithmetic branches to the event's existing eligibility and choice checks."""
if __package__:
    from . import decision_effects_paths as paths,weight_arithmetic as math
else:
    import decision_effects_paths as paths
    import weight_arithmetic as math

expect,require = paths.expect,math.require


def route(data,g):
    paths.eligibility(data)
    paths.weight(data,g)
    require((1<<64)-0xffffac1d29dc725c==math.LIMIT+1 and
            (1<<64)-0xffff583a53b8e4b9==2*math.LIMIT+1 and
            (0x9502f8+1)*1024==math.LARGE,"dispatch bounds")
    checked = {}
    def block(start,limit,*instructions):
        require(expect(data,start,*instructions)==limit,"unverified arithmetic exit",hex(start))
        checked[hex(start)] = dict(end=hex(limit),operations=len(instructions))

    # s = a*100000 + r1, a*100000 = b*10000000 + r2.
    # Both low subtractions yield exact small positive remainders, even
    # when the intermediate products do not fit an unsigned 32-bit word.
    block(0x16B3B56,0x16B3BE2,
          "mov rax, rcx","imul rsi","mov rax, rdx","shr rax, 0x3f","sar rdx, 0xe",
          "add rdx, rax","imul rsi, rdx, 0x186a0","sub ecx, esi",
          "movabs rdx, 0xd6bf94d5e57a42bd","mov rax, rsi","imul rdx","add rdx, rsi",
          "mov rax, rdx","shr rax, 0x3f","sar rdx, 0x17","add rdx, rax",
          "imul rax, rdx, 0x186a0","imul edx, edx, 0x989680","sub esi, edx",
          "movsxd rdx, esi","imul rdx, rdx, 0x51eb851f","mov rsi, rdx","shr rsi, 0x3f",
          "sar rdx, 0x25","add edx, esi","movsxd rdi, edx","movsxd rcx, ecx",
          "imul rcx, rcx, 0x51eb851f","mov rsi, rcx","shr rsi, 0x3f","sar rcx, 0x25",
          "add ecx, esi","movsxd rdx, ecx","add rdx, rax","add rdx, rdi","jmp 0x16b3f18")
    # Nonpositive total and positive total below 100 are distinct. The
    # positive case still calls both the global RNG and a getter.
    block(0x16B3EAF,0x16B3EF7,
          "lea rsi, [rip + 0x225b646]","lea rdi, [rbp - 0x78]","mov edx, 0x481",
          "mov ecx, 0x1000","call 0x3494a70","mov r14, qword ptr [r12 + 0x20]",
          "mov rdi, rbx","call 0x16c68d0","mov rcx, qword ptr [rax + 0x1888]",
          "lea rsi, [rip + 0x225b9f7]","lea rdi, [rbp - 0x78]","mov rdx, r14",
          "xor eax, eax","call 0x3494ac0","jmp 0x16b40af")
    block(0x16B408B,0x16B40AF,
          "mov rax, qword ptr [rbp - 0xf8]","xor ecx, ecx","xor r12d, r12d",
          "cmp byte ptr [rax + r12], 0","jne 0x16b457b","add r12, 1",
          "add rcx, 0x10","cmp r12, rsi","jl 0x16b4097")
    block(0x16B457B,0x16B459A,
          "mov rax, qword ptr [rbp - 0x48]","mov rax, qword ptr [rax + 0x628]",
          "mov rdi, qword ptr [rax + rcx]","mov rsi, qword ptr [rbp - 0x38]",
          "call 0x16ba880","mov r13, qword ptr [rbp - 0x90]")

    # Large denominator. An oversized weight uses the denominator
    # truncated to full units, not the original fixed-point value.
    block(0x16B3F9A,0x16B408B,
          "mov r15, rdx","mov rax, rdx","shr rax, 0x3f","sar r15, 0xe","add r15, rax",
          "xor ebx, ebx","xor r12d, r12d","xor r13d, r13d","jmp 0x16b400e",
          "mov rcx, rax","or rcx, r15","shr rcx, 0x20","je 0x16b4078","cqo","idiv r15",
          "movabs rcx, 0x29f16b11c6d1e109","imul rcx","mov rax, rdx","shr rax, 0x3f",
          "shr rdx, 0xe","add edx, eax","add r13d, edx","cmp r14d, r13d","jle 0x16b4593",
          "mov rax, qword ptr [rbp - 0x48]","mov esi, dword ptr [rax + 0x634]",
          "add r12, 1","movsxd rax, esi","add rbx, 0x10","cmp r12, rax","jge 0x16b40af",
          "mov rax, qword ptr [rbp - 0xf8]","cmp byte ptr [rax + r12], 0","je 0x16b3ffa",
          "mov rax, qword ptr [rbp - 0x48]","mov rax, qword ptr [rax + 0x628]",
          "mov rdi, qword ptr [rax + rbx]","mov rsi, qword ptr [rbp - 0x38]",
          "call 0x16ba880","movabs rcx, 0xffffac1d29dc725c","add rcx, rax",
          "movabs rdx, 0xffff583a53b8e4b9","cmp rcx, rdx","jb 0x16b3fb5",
          "imul rax, rax, 0x186a0","mov rcx, rax","mov rsi, qword ptr [rbp - 0xb8]",
          "or rcx, rsi","shr rcx, 0x20","je 0x16b4082","cqo","idiv rsi","jmp 0x16b3fca",
          "xor edx, edx","div r15d","jmp 0x16b3fca","xor edx, edx","div esi","jmp 0x16b3fca")

    # Small denominator but a weight large enough to require splitting.
    # The ordinary direct path already verifies the other branch to 0x16b4511.
    block(0x16B44C5,0x16B4511,
          "mov rax, rcx","movabs rdx, 0x29f16b11c6d1e109","imul rdx","mov rax, rdx",
          "shr rax, 0x3f","sar rdx, 0xe","add rdx, rax","imul rsi, rdx, 0x186a0",
          "mov rax, rsi","mov rdi, qword ptr [rbp - 0xb8]","or rax, rdi",
          "shr rax, 0x20","mov r13, qword ptr [rbp - 0x90]","je 0x16b451c",
          "mov rax, rsi","cqo","idiv rdi","mov r8, rax","jmp 0x16b4525")
    block(0x16B451C,0x16B457B,
          "mov eax, esi","xor edx, edx","div edi","mov r8d, eax","sub rcx, rsi",
          "imul rax, rdx, 0x186a0","mov rdx, rax","or rdx, rdi","shr rdx, 0x20",
          "je 0x16b4545","cqo","idiv rdi","mov rsi, rax","jmp 0x16b454b",
          "xor edx, edx","div edi","mov esi, eax","imul r8, r8, 0x186a0",
          "imul rax, rcx, 0x186a0","mov rcx, rax","or rcx, rdi","shr rcx, 0x20",
          "je 0x16b456c","cqo","idiv rdi","jmp 0x16b4570","xor edx, edx","div edi",
          "add rsi, r8","add rsi, rax","jmp 0x16b4435")
    return checked
