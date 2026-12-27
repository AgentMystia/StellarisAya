/* Linux 27144646. Keep the original function size, all calls and all
   unwind rules. Share the original zero comparison at 0xde1b3c. */
.intel_syntax noprefix
.section .site_inplace_scan,"ax",@progbits
.Lbegin:                            /* 0xde1ac3, flags from TEST ECX, ECX */
    jle .Lempty
    movsxd r8, ebp
    mov rsi, [rdx+0x10]
    shl rcx, 2
    xor eax, eax
    xor edi, edi

/* d = end - cursor modulo 2^64. Bit 2 flips on every four-byte
   increment, even when cursor and end differ in their lowest two bits.
   If bit 2 is clear then the next increment cannot exhaust the input. */
.Lparity:                           /* 0xde1ad4, formerly two NOPs */
    sub rcx, rdi
    test cl, 4
    lea rcx, [rcx+rdi]
    jmp .Lchoose
.Loriginal_entry:                   /* 0xde1ae0, arbitrary cursor */
    jmp .Lparity
.Lchoose:
    jnz .Lsecond
.Lfirst:
    cmp dword ptr [rsi+rdi], ebp
    je .Lhit
    add rdi, 4
.Lsecond:
    cmp dword ptr [rsi+rdi], ebp
    je .Lhit
    add rdi, 4
    cmp rcx, rdi
    jne .Lfirst
    jmp .Lmiss
.Lempty:
    xor eax, eax
    jmp .Lmiss
    .org .Lbegin + (0xde1b03-0xde1ac3), 0x90
.Lhit:
    .set .Lmiss,.Lhit+(0xde1b3c-0xde1b03)
