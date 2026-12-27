/* Local Wave fixture only. The boundaries and target addresses are fixed to 27144646. */
.intel_syntax noprefix
.text
wave:
    mov rax,r8
    imul r8
    imul r10
    shr rdx,14
    mov rsi,rdx
    cmp rsi,rbx
    ja wave+(0x349217a-0x34920d8)
    imul rsi,r8
    mov rax,rsi
    imul r10
    mov r9,rdx
    sar r9,14
    shr rdx,63
    add r9,rdx
    cmp r8,157080
    ja wave+(0x34921d0-0x34920d8)
    mov rax,r9
    imul r8
    imul r10
    shr rdx,14
    add ebx,edx
    xchg eax,edx
    imul r8
    imul r10
    shr rdx,14
    mov edi,edx
    jmp wave+(0x34922ca-0x34920d8)
.section .note.GNU-stack,"",@progbits
