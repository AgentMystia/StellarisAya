/* Ordered modifier scans. Keep the first comparison, hit and increment
 * at their original addresses. Both exits restore the caller's cursor,
 * byte limit and arithmetic flags. No lookup crosses another lookup.
 */
.intel_syntax noprefix
#include "frames.inc"
#ifdef ADD_MOTION
#include "motion.inc"
#else
/* The shared linker requires a nonempty original-page section. */
.text
    nop
#endif

/* On entry to lane i, cur = base + q + 4*WIDTH - 1, end = e - q - 4*WIDTH.
 * On exit from this fragment they are base + q + 4*i and base + e.
 * Placing some of these before the loop allows short JE on every lane. */
.macro hit name, i, cur, end, dest
.Lhit_\name\()_\i:
    lea \cur,[\cur-4*WIDTH+1+4*\i]
    lea \end,[\end+\cur+4*(WIDTH-\i)]
    jmp \dest
.endm

.macro leave name, base, cur, end
    sub \end,\base
    sub \cur,\base
    cmp \cur,\cur
    jmp \name\()_hit
.endm

.macro restore base, cur, end
    sub \cur,\base
    sub \cur,4*WIDTH-1
    add \end,\cur
    cmp \end,\cur
.endm

.macro search name, base, key, cur, low, end, lowend, head, section, origin
.section .site_\name,"ax",@progbits
    jmp lookup_\name
.section \section,"ax",@progbits
    .org \origin,0x90
lookup_\name:
    original_frame \name
    cmp \end,\cur
    je \name\()_miss
    sub \end,\cur
    lea \cur,[\base+\cur+4*WIDTH-1]
    jmp .Lguard_\name
    .irp i,0,1,2,3,4,5
    .if \i < WIDTH/2-2
        hit \name,\i,\cur,\end,.Lbefore_\name
    .endif
    .endr
.Lbefore_\name:
    leave \name,\base,\cur,\end
    .p2align 5
.Lloop_\name:
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i < WIDTH
        cmp dword ptr [\cur-4*WIDTH+1+4*\i],\key
        je .Lhit_\name\()_\i
    .endif
    .endr
    add \cur,4*WIDTH
.Lguard_\name:
    /* The last byte of the preceding word was readable. A zero mask
     * means the next span would be the first to enter the next page. */
    test \low,4096-4*WIDTH
    jz .Lretry_\name
    sub \end,4*WIDTH
    jae .Lloop_\name
    jmp .Lsmall_\name
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i >= WIDTH/2-2
    .if \i < WIDTH
        hit \name,\i,\cur,\end,.Lafter_\name
    .endif
    .endif
    .endr
.Lafter_\name:
    leave \name,\base,\cur,\end
.Lretry_\name:
    restore \base,\cur,\end
    jne \head
    jmp \name\()_miss
.Lsmall_\name:
    add \end,4*WIDTH
    test \lowend,3
    jnz .Lretry_\name
    restore \base,\cur,\end
    je \name\()_miss
.Ltail_\name:
    cmp dword ptr [\base+\cur],\key
    je \name\()_hit
    add \cur,4
    cmp \end,\cur
    jne .Ltail_\name
    jmp \name\()_miss
    .cfi_endproc
.endm

search ship_a, rcx, edx, rax, eax, r9, r9d, 0x1ca2b00, .fast, 0
search ship_b, rcx, edx, rdi, edi, r11, r11d, 0x1ca2c00, .fast, 512
search scale, rcx, eax, rdi, edi, rdx, edx, 0xa38010, .fast, 1024
search combine, rdi, ecx, rdx, edx, rbx, ebx, 0xa37dd0, .fast, 1536
.section .note.GNU-stack,"",@progbits
