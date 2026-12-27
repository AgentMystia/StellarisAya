/* In-place tails. No CALL, store, reallocation or spill is replaced.
   Each forced disp32 makes LEA occupy the full eight-byte LEA/ADD pair.
   The immediately following CMP consumes the value and replaces FLAGS. */
.intel_syntax noprefix

.section .site_insert_key,"ax",@progbits
    /* Equality leaves RAX equal to RBX+4*R8. Bypass the duplicate LEA. */
    je insert_key_hit

.section .site_insert_copy,"ax",@progbits
    {disp32} lea rbp, [rdx+r9-16]

.section .site_insert_merge,"ax",@progbits
    {disp32} lea rbp, [rdx+r9-16]

.section .site_insert_link,"ax",@progbits
    {disp32} lea rbx, [r12+rax-32]
