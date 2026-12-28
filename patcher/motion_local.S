/* Linux 27144646. Stay inside the original Motion frame.
   For n >= 2, start with n >> 1. Use the tighter upper bound
   floor(21*n/2^22) + 49933 only for a positive, nonzero quotient
   and an exact signed product. All other inputs keep the old seed. */
.intel_syntax noprefix
.macro local_root site, n, before, size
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
    cmp \n,2
    jb .Lsmall_\site
.ifc \site,root_c
    lea r11,[rip+root_table]
.endif
.ifnc \site,root_d
    mov r10d,0xb504f333
.endif
    mov rsi,\n
    shr rsi,1
    imul rax,\n,21
.ifc \site,root_d
    jno .Lseed_\site
.else
    jo .Ldiv_\site
    sar rax,22
    jns .Lseed_\site
.endif
.endif
    .org .Lbegin_\site+\before,0x90
.Ldiv_\site:
    mov rax,\n
    cqo
    idiv rsi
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
    shr rdx,32
    jmp .Ldiv_\site
.Lseed_\site:
.ifc \site,root_d
    sar rax,22
    js .Ldiv_\site
    jz .Ldiv_\site
    jmp .Lbegin_\site+(0x1c2ba56-0x1c2b9fa)
    .set .Lsmall_\site,.Lbegin_\site+(0x1c2ba98-0x1c2b9fa)
    .set .Lend_\site,.Lbegin_\site+(0x1c2ba9b-0x1c2b9fa)
    .org .Lbegin_\site+\size,0x90
.else
.ifc \site,root_a
    imul rax,rdi,21
    jo .Ldiv_\site
    shr rax,22
.endif
    jz .Ldiv_\site
    lea rsi,[rax+49933]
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
.endif
.endm
local_root root_a, rdi, 19, 79
local_root root_b, rcx, 34, 90
local_root root_c, rcx, 37, 89
local_root root_d, rdi, 22, 74
/* E jumps over this ten-byte alignment slot, even on its retry.
   Only D's successful positive estimate reaches this instruction. */
.section .site_root_d_seed,"ax",@progbits
.Ld_seed:
    lea rsi,[rax+49933]
    jmp .Ld_seed+(0x1c2ba10-0x1c2ba56)
    nop
.section .note.GNU-stack,"",@progbits
