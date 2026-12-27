/* Two comparisons per search step. The original table accesses remain at
   0x14bd06e and 0x14bd077. No helper, stack or data access is introduced. */
.intel_syntax noprefix
.section .site_pair_header,"ax",@progbits
.Lbase:
    .set .Lhalf,.Lbase+0x29
#ifdef ORIGINAL
    movabs rdx, 0x0fffffffffffffff
    and rbx,rdx
    mov rdx,r8
#endif
    mov rdi,rbx
    jmp .Lhalf
#ifdef SELECT
    .org .Lbase+(0x14bd04f-0x14bd039),0x90
    sub rsi,rdi
#else
# ifdef ORIGINAL
    .nops 2
# else
    .org .Lbase+(0x14bd050-0x14bd039),0x90
# endif
    xor esi,esi
#endif
    shl rsi,4
    add rdx,rsi
    cmp rbx,1
    mov rbx,rdi
    .set .Lend,.Lbase+(0x14bd090-0x14bd039)
    jbe .Lend

.section .site_pair_choice,"ax",@progbits
.Ltest:
    .set .Lzero,.Ltest+(0x14bd050-0x14bd083)
    .set .Lsub,.Lzero-1
    .set .Lscale,.Lzero+2
#ifdef PRODUCT
    mov rsi,rbx
    sub rsi,rdi
    imul rsi,rbp
    jmp .Lscale
#else
    test bpl,bpl
# ifdef SELECT
    mov rsi,rbx
    cmove rsi,rdi
    jmp .Lsub
# else
    je .Lzero
    mov rsi,rbx
    sub rsi,rdi
    jmp .Lscale
# endif
#endif
    .org .Ltest+13,0x90
.section .note.GNU-stack,"",@progbits
