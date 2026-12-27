/* Fixture Z: no changes in the empty arm. Reuse the positive page body
   verified for B, at the very same PCs. The second layout (P) borrows
   only the resource alignment NOPs instead of touching its amount arm. */
.intel_syntax noprefix
#include "frames.inc"

.macro fragment name,cur,low,gap,missdelta,padded,filename
    .section .ztail_\name,"ax",@progbits
.Llocal_\name:
    .set .Lhead_\name, .Llocal_\name-9
    .set .Lgate_\name, .Lhead_\name+\gap
    cmp cl,\low
    jg .Lhead_\name
    jmp .Lgate_\name
    .org .Llocal_\name+7,0x90

    .section .zgate_\name,"ax",@progbits
.Lgatebase_\name:
    .set .Lmiss_\name, .Lgatebase_\name+\missdelta
    .if \padded
        .set .Lorig_\name, .Lgatebase_\name+12
        jmp .Lorig_\name
    .else
        /* Unsigned RAX >= 100001 covers the upper clamp and negatives.
           For 0..100000 the old RCX write dies at the common LEA. */
        cmp rax,100001
        jae cold_\name
        jmp .Lmiss_\name
    .endif
.globl dispatch_\name
dispatch_\name:
    cmp rcx,\cur
    je .Lmiss_\name
    jmp active_\name
    .if \padded
        .org .Lgatebase_\name+12,0x90
    .else
        .org .Lgatebase_\name+25,0x90
    .endif

    .section .zbody_\name,"ax",@progbits
.globl start_\name
start_\name:
    original_frame \name
    .org start_\name+6,0x90
.globl active_\name
active_\name:
    .incbin "\filename"
    .if !\padded
.globl cold_\name
cold_\name:
        /* Repeat the identical TEST that supplies the negative edge.
           Recreate the final old CMP and limit on the positive edge. */
        test rax,rax
        js \name\()_negative
        mov ecx,100000
        cmp rax,100001
        mov rax,rcx
        jmp \name\()_miss
    .endif
    .cfi_endproc
.endm

fragment econ_category,rdx,dl,0x54,25,0,c.bin
#ifdef PAD_RESOURCE
fragment econ_resource,rdi,dil,-10,0x68,1,r.bin
#else
fragment econ_resource,rdi,dil,0x51,25,0,r.bin
#endif
.section .note.GNU-stack,"",@progbits
