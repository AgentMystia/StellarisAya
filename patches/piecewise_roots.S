/* Append to the existing v23s fast section, leaving its old entries
   in place. No memory operands, extra pushes or function calls.
   The negative path always returns to the original signed division. */
.intel_syntax noprefix
.macro piecewise site, n, low, high
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.section .fast,"ax",@progbits
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx,\n
    cmp rdx,32
    jl .Lsmall_\site
    mov rax,\n
    shr rax,32
#ifdef PIECEWISE_DIV32
    mov \high,eax
#endif
    jnz .Llarge_\site
.Lpower_\site:
    mov rsi,rcx
#ifdef PIECEWISE_NEAREST
    /* p = 2^ceil(k/2), giving the smaller of the two adjacent
       power-of-two tangents. The sum can require 33 bits. */
    bsr rcx,rdx
    inc ecx
    shr ecx,1
    mov eax,1
    shl eax,cl
    shr rdx,cl
    add rdx,rax
    shr rdx,1
#else
    /* h = floor(k/2). The shifted part is strictly below 2^h. */
    bsr rax,rdx
    shr eax,1
    lea ecx,[rax+2]
    shr rdx,cl
    bts edx,eax
#endif
    mov rcx,rsi
.Lready_\site:
#ifdef PIECEWISE_DIV32
    /* The positive quotient is <= floor(sqrt(n))+2 < 2^32.
       Preserve every bit of the dividend by taking EDX:EAX. */
    mov esi,edx
    mov edx,\high
    mov eax,\low
    div esi
    add rax,rsi
.Lsum_\site:
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl .Lready_\site
    mov \high,0xb504f333
.ifc \site,root_c
    lea r11,[rip+root_c_hit+(0x3af7618-0x1c2cc67)]
.endif
    jmp \site\()_miss
#else
    jmp \site\()_hit
#endif
.Llarge_\site:
    cmp eax,2
#ifdef PIECEWISE_NEAREST
    jne .Lpower_\site
#else
    je .Ltangent_\site
    cmp eax,8
    jae .Lpower_\site
    shr rdx,18
    add edx,65536
#ifdef PIECEWISE_DIV32
    jmp .Lready_\site
#else
    jmp \site\()_hit
#endif
#endif
.Ltangent_\site:
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
#ifdef PIECEWISE_DIV32
    jmp .Lready_\site
#else
    jmp \site\()_hit
#endif
.Lsmall_\site:
    /* JL preserved CF from CMP. Only negative signed inputs in this
       branch are unsigned >= 32, including INT64_MIN. */
    jae .Lnegative_\site
#ifdef PIECEWISE_DIV32
    cmp edx,8
    jae .Ltiny_\site
    /* For 2..7 compute both the terminal divisor and the unrounded
       terminal sum exactly, including the successor one above r. */
    lea esi,[rdx+4]
    lea eax,[rdx+rdx*2+24]
    shr esi,2
    shr eax,3
    jmp .Lsum_\site
.Ltiny_\site:
    xor \high,\high
#endif
    /* floor((728+n*(99-n))/512) is exact on 2..31. */
    lea eax,[rdx-99]
    imul eax,edx
    mov edx,728
    sub edx,eax
    shr edx,9
#ifdef PIECEWISE_DIV32
    jmp .Lready_\site
#else
    jmp \site\()_hit
#endif
.Lnegative_\site:
    shr rdx,1
    jmp \site\()_hit
    .cfi_endproc
.endm
piecewise root_a, rdi, edi, ebx
piecewise root_b, rcx, ecx, r10d
piecewise root_c, rcx, ecx, r10d
