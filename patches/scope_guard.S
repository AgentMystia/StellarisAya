/* The caller has just zero extended a 32 bit identifier into R8D.
   All three actual field reads precede this block. */
.intel_syntax noprefix
#ifdef CHECK_GUARD
.section .site_scope_guard,"ax",@progbits
.Lguard:
    .set .Lroute,.Lguard+0x36
#ifdef ID_FIRST
    cmp rdi,0
    setne r9b
    mov eax,-1
    cmp r8,rax
    sete al
    jne .Lroute
    test rdi,rdi
    jne .Lroute
#else
    mov eax,-1
    cmp r8,rax
    sete al
    test rdi,rdi
    setne r9b
    /* AL=1 and R9B=0 is the only fallthrough. */
    cmp al,r9b
    jbe .Lroute
    nop dword ptr [rax]
#endif
#endif
#ifdef LOW_FIRST
.section .site_scope_rank,"ax",@progbits
    cmp rsi,1023
    jle scope_rank_hit
    cmp rsi,2097151
    jg scope_rank_miss
#endif
.section .note.GNU-stack,"",@progbits
