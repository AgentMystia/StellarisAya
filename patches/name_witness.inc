/* Local 4.6.2 screening fragment. Count nonempty rows only in the sense
 * of prior execution. Enter here via the 17th row, after all original
 * signature checks. This fragment is spliced into name_entry.S by the
 * fixture builder. Neither route is used by an installation command. */
#ifdef CHECK_KEY_PAGE
    mov rsi,[rsp+0x60]
    and esi,4095
    cmp esi,4064
    ja .Lregular
#endif
#ifdef CHECK_NAME_PAGE
    test r15,r15
    je .Lordinary
    lea rsi,[r14+0x28]
    and rsi,-4096
    sub rsi,rdi
    neg rsi
    cmp rsi,4064
    ja .Lordinary
    /* Match the stored return address even on an omitted call. */
    mov rsi,[rsp+0x60]
    lea rax,[rip+original_return]
    mov [rsp-8],rax
    jmp .Lmore
.Lordinary:
    test rdx,rdx
#endif
#ifdef LENGTH_AFTER_READS
    test r15,r15
    jne .Lmore
#endif
