/* Only the in-place AND context decision. MOVZX of the flag to ECX makes
   the 64-bit OR exactly the old disjunction. If the flag is nonzero, the
   following native CMOVNE replaces the entire temporary before use. */
.intel_syntax noprefix
.section .site_trigger_context,"ax",@progbits
    or rax, rcx
    jne trigger_context_hit
