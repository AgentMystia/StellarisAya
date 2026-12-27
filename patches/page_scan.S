/* The original four-byte read, its early hit and cursor increment stay
   at their old PCs. Only the subsequent CMP/JNE pair is redirected.
   No first touch of a new page can occur in an expanded group when
   page permissions remain stable. */
.intel_syntax noprefix
#include "frames.inc"

.macro ordered name, base, key, cur, low, end, head, seg, disp
.section .site_\name,"ax",@progbits
    jmp lookup_\name
.section \seg,"ax",@progbits
    .org \disp,0x90
lookup_\name:
    original_frame \name
    sub \end,\cur
    je .Lsame_\name
    lea \cur,[\base+\cur+4*WIDTH-1]
    .p2align 5
.Lguard_\name:
#ifndef UNGUARDED
    test \low,4096-4*WIDTH
    jz .Lrecover_\name
#endif
    sub \end,4*WIDTH
    jb .Lshort_\name
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i < WIDTH
        cmp dword ptr [\cur-4*WIDTH+1+4*\i],\key
        je .Lhit_\name\()_\i
    .endif
    .endr
    add \cur,4*WIDTH
    jmp .Lguard_\name
.Lshort_\name:
    add \end,4*WIDTH
    test ecx,3
    jnz .Lrecover_\name
    sub \cur,\base
    sub \cur,4*WIDTH-1
    add \end,\cur
    cmp \end,\cur
    je \name\()_miss
.Lscalar_\name:
    cmp dword ptr [\base+\cur],\key
    je \name\()_hit
    add \cur,4
    cmp \end,\cur
    jne .Lscalar_\name
    jmp \name\()_miss
.Lrecover_\name:
    sub \cur,\base
    sub \cur,4*WIDTH-1
    add \end,\cur
    cmp \end,\cur
    jne \head
    jmp \name\()_miss
.Lsame_\name:
    mov \end,\cur
    jmp \name\()_miss
    .irp i,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .if \i < WIDTH
.Lhit_\name\()_\i:
        lea \cur,[\cur-4*WIDTH+1+4*\i]
        lea \end,[\end+\cur+4*(WIDTH-\i)]
        .if \i > 0
            jmp .Lfinish_\name
        .endif
    .endif
    .endr
.Lfinish_\name:
    sub \end,\base
    sub \cur,\base
    cmp \cur,\cur
    jmp \name\()_hit
    .cfi_endproc
.endm

ordered econ_category, rsi, ebp, rdx, edx, rcx, 0xde0a90, .text, 0
ordered econ_resource, rsi, ebp, rdi, edi, rcx, 0xde1ae0, .fast, 0
ordered cap_de, rsi, 0xde, rdx, edx, rcx, 0x14e7c60, .fast, 640
.section .note.GNU-stack,"",@progbits
