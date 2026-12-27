/* Linux 27144646, same three intervals and signed IDIV fault PCs.
   For 2 <= n < 2^63 use floor(n/4)+1 up to n=2^18-1, then
   floor(n/2^18)+65536. For a signed negative input use n>>1. */
.intel_syntax noprefix

.macro linear site, n, size
.section .site_\site,"ax",@progbits
.Lbegin_\site:
.ifc \site,root_a
    mov ebx,0xb504f333
    mov rsi,rdi
    cmp rdi,2
    jb .Lend_\site
    shr rsi,1
    jno .Lseed_\site
.else
    cmp rcx,2
    jb .Lsmall_\site
.ifc \site,root_c
    lea r11,[rip+root_table]
.endif
    mov rsi,rcx
    shr rsi,1
    jo .Ldiv_\site        /* OF is the old sign bit for SHR by one. */
    mov rax,rsi
    shr rax,17
    jz .Lseed_\site
    lea rsi,[rax+65536]
.endif
.Ldiv_\site:
    mov rax,\n
    cqo
    idiv rsi
.ifnc \site,root_a
    /* The first divisor is positive, so even INT64_MIN cannot trap.
       R10D is restored before every exit and every later division. */
    mov r10d,0xb504f333
.endif
    add rax,rsi
    mov rdx,rax
    jns .Lhalf_\site
    inc rdx
.Lhalf_\site:
    sar rdx,1
    cmp rdx,rsi
    jge .Lend_\site
    mov rsi,rdx
    or rdx,\n
    shr rdx,32           /* Preserve the flags entering a possible #DE. */
    jmp .Ldiv_\site
.Lseed_\site:
.ifc \site,root_a
    shr rsi,17
    lea rsi,[rsi+65536]  /* LEA preserves the shift's zero flag. */
    jnz .Ldiv_\site
    lea esi,[rdi+4]
    shr esi,2
.else
    shr esi,1
    inc esi
.endif
    jmp .Ldiv_\site
    .org .Lbegin_\site+\size,0x90
.ifc \site,root_b
    .set .Lsmall_\site,.Lbegin_\site+(0x1c2bce0-0x1c2bb5e)
    .set .Lend_\site,.Lbegin_\site+(0x1c2bce9-0x1c2bb5e)
.else
.ifc \site,root_c
    .set .Lsmall_\site,.Lbegin_\site+\size
    .set .Lend_\site,.Lbegin_\site+(0x1c2ccc4-0x1c2cc5b)
.else
.Lend_\site:
.endif
.endif
.endm

linear root_a, rdi, 79
linear root_b, rcx, 90
linear root_c, rcx, 89
