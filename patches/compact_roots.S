/* In-place integer-only distance. The original unsigned small cases,
   negative dividend seed, signed divide PC, final compare and exits
   survive. No save/restore, extra segment, data access or new FDE. */
.intel_syntax noprefix
.macro compact site, n, before, size
.section .site_\site,"ax",@progbits
.Lentry_\site:
.ifc \site,root_a
    mov ebx,0xb504f333
    mov rsi,rdi
    cmp rdi,2
    jb .Ldone_\site
    shr rsi,1
.else
    cmp rcx,2
    jb .Lsmall_\site
    mov r10d,0xb504f333
.ifc \site,root_c
    lea r11,[rip+root_table]
.endif
    mov rsi,rcx
    shr rsi,1
    cmp rcx,8
    jl .Ldiv_\site
    bsr rax,rcx
.endif
    jmp .Lseed_\site
    .org .Lentry_\site + \before,0x90
.Ldiv_\site:
    mov rax,\n
    cqo
    idiv rsi
    add rax,rsi
    cqo
    neg edx      /* zero-extended negativity bit, even for INT64_MIN */
    add rdx,rax
    sar rdx,1
    cmp rdx,rsi
    jge .Ldone_\site
    mov rsi,rdx
    or rdx,\n
    shr rdx,32   /* preserve the flags entering a possible divide fault */
    jmp .Ldiv_\site
.Lseed_\site:
.ifc \site,root_a
    cmp rdi,8
    jl .Ldiv_\site
    bsr rax,rdi
.endif
    shr eax,1
    inc eax
    xor esi,esi
    bts rsi,rax
    jmp .Ldiv_\site
    .org .Lentry_\site + \size,0x90
.ifc \site,root_b
    .set .Lsmall_\site,.Lentry_\site+(0x1c2bce0-0x1c2bb5e)
    .set .Ldone_\site,.Lentry_\site+(0x1c2bce9-0x1c2bb5e)
.else
.ifc \site,root_c
    .set .Lsmall_\site,.Lentry_\site+\size
    .set .Ldone_\site,.Lentry_\site+(0x1c2ccc4-0x1c2cc5b)
.else
.Ldone_\site:
.endif
.endif
.endm
compact root_a, rdi, 19, 79
compact root_b, rcx, 34, 90
compact root_c, rcx, 37, 89
