/* One exact-width comparison per logical read. No SIMD, inferred hit or
   prefetch. End counts down to the start of the next complete group.
   The scalar loop also handles arbitrary nonzero incoming cursors. */
.intel_syntax noprefix
#include "frames.inc"

.macro kernel site, base, key, cur, end, section, offset
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.section \section,"ax",@progbits
    .org \offset, 0x90
lookup_\site:
    original_frame \site
    test \cur,\cur
    jne .Lscalar_\site
    cmp \end, 4*WIDTH
    jb .Lscalar_\site
    sub \end, 4*WIDTH
#ifdef POINTER
    mov \cur,\base
#endif
    .p2align 5
.Lgroup_\site:
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i < WIDTH
#ifdef POINTER
        cmp dword ptr [\cur + 4*\i], \key
#else
        cmp dword ptr [\base + \cur + 4*\i], \key
#endif
        je .Lhit_\site\()_\i
    .endif
    .endr
    add \cur, 4*WIDTH
    sub \end, 4*WIDTH
    jae .Lgroup_\site
#ifdef POINTER
    sub \cur,\base
#endif
    add \end, 4*WIDTH
    lea \end,[\end+\cur]
    cmp \end,\cur
    je \site\()_miss
.Lscalar_\site:
    cmp dword ptr [\base+\cur],\key
    je \site\()_hit
    add \cur,4
    cmp \end,\cur
    jne .Lscalar_\site
    jmp \site\()_miss
    .irp i,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .if \i < WIDTH
.Lhit_\site\()_\i:
        .if \i > 0
            lea \cur,[\cur + 4*\i]
        .endif
        lea \end,[\end + \cur + 4*(WIDTH-\i)]
        .if \i > 0
            jmp .Lfinish_\site
        .endif
    .endif
    .endr
.Lfinish_\site:
#ifdef POINTER
    sub \end,\base
    sub \cur,\base
#endif
    cmp \cur,\cur
    jmp \site\()_hit
    .cfi_endproc
.endm

kernel econ_category, rsi, ebp, rdx, rcx, .text, 0
kernel econ_resource, rsi, ebp, rdi, rcx, .fast, 0
kernel cap_de, rsi, 0xde, rdx, rcx, .fast, 512
.section .note.GNU-stack,"",@progbits
