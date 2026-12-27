/* Isolated Linux comparator tests. prefix.bin is the checked local reference
   through the transfer of the byte mask to EAX. No game data is embedded. */
.intel_syntax noprefix
.text
.Lstart:
#ifdef DIRECT
    .incbin "original.bin"
#else
    .incbin "prefix.bin"
#ifdef LOW_BIT
    test al,1
    je .Lother
    bsf eax,eax
    movzx ecx,byte ptr [rsi]
    movzx eax,byte ptr [rdi]
    sub eax,ecx
    ret
#else
#ifdef TRAILING
    tzcnt eax,eax
    jc .Lmatch
#else
    test eax,eax
    je .Lmatch
    bsf eax,eax
#endif
    movzx ecx,byte ptr [rsi+rax]
    movzx eax,byte ptr [rdi+rax]
    sub eax,ecx
    ret
.Lmatch:
#ifdef TRAILING
    xor eax,eax
#endif
    ret
#endif
#endif
    .org .Lstart + 64, 0xcc
    jmp .Lstart+(0x8023e0-0x600080)
#ifdef LOW_BIT
.Lother:
    test eax,eax
    je .Ldone
    bsf eax,eax
    movzx ecx,byte ptr [rsi+rax]
    movzx eax,byte ptr [rdi+rax]
    sub eax,ecx
.Ldone:
    ret
#endif
.section .note.GNU-stack,"",@progbits
