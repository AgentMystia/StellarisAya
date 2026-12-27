/* Search the live registry in order. Keep the native bcmp call PC.
   On entry EBX was zero extended and is positive. R12 holds the end
   of the vector. RBX is the negative remaining count at each probe. */
.intel_syntax noprefix
.section .site_name_walk,"ax",@progbits
.Lbegin:
    mov r12, [rax+0x40]
    mov r13, [rsp+0x30]
    mov [rsp+0x60], r13
    mov rbp, [rsp+0x38]
    lea r12, [r12+rbx*8]
    not rbx
.Lnext:
    inc rbx
    je .Lmiss
#ifdef PREFIX_EIGHT
    cmp rbx, -3
#else
    cmp rbx, -4
#endif
    jg .Llast
    mov r14, [r12+rbx*8]
    cmp [r14+0x28], rbp
    je .Lfound
    mov r14, [r12+rbx*8+8]
    cmp [r14+0x28], rbp
    je .Lone
#ifdef PREFIX_EIGHT
    add rbx, 2
#else
    mov r14, [r12+rbx*8+16]
    cmp [r14+0x28], rbp
    je .Ltwo
    add rbx, 3
#endif
.Llast:
    mov r14, [r12+rbx*8]
    cmp [r14+0x28], rbp
    jne .Lnext
    jmp .Lfound
#ifndef PREFIX_EIGHT
.Ltwo:
    inc rbx
#endif
.Lone:
    inc rbx
.Lfound:
    test rbp, rbp
    je .Lhit
    mov rdi, [r14+0x20]
    mov rsi, r13
    mov rdx, rbp
#ifdef PREFIX_EIGHT
    cmp rbp, 8
    jb .Lcall
    mov rax, [rdi]
    cmp rax, [rsi]
    jne .Lnext
#endif
    .org .Lbegin + (0x1076221-0x10761b7), 0x90
.Lcall:
    call native_bcmp
    test eax, eax
    jne .Lnext
    .org .Lbegin + (0x1076230-0x10761b7), 0x90
.Lhit:
    .set .Lmiss,.Lhit+16
