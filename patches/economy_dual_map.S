/* Separate positive lengths before the first key. This experiment uses a
   declared PC translation for first-key faults. Never use it as an exact-PC
   substitute. Only the ordinary positive parent entrance is exposed. */
.intel_syntax noprefix
#include "frames.inc"

.section .prefix_econ_category,"ax",@progbits
.Lcat:
    cmp ecx,LIMIT_ROWS
    ja .Lcat+0x27
    shl ecx,2
    xor eax,eax
    cdq
.Lsmallcat:
    cmp dword ptr [rsi+rdx],ebp
    je .Lcat+0x2c
    add edx,4
    cmp ecx,edx
    jne .Lsmallcat
    jmp .Lcat+0x68

.section .join_econ_category,"ax",@progbits
.Lrelay:
    jmp .Lrelay+0x4d
    jmp big_econ_category

.section .prefix_econ_resource,"ax",@progbits
.Lres:
    cmp ecx,LIMIT_ROWS
    ja big_econ_resource
    shl rcx,2
    xor eax,eax
    xor edi,edi
    .nops 3

.macro helper name,cur,cur32,file
    .section .helper_\name,"ax",@progbits
.globl body_\name
body_\name:
    original_frame \name
    .org body_\name+6,0x90
active_\name:
    .incbin "\file"
.globl big_\name
big_\name:
    shl rcx,2
    xor eax,eax
    xor \cur32,\cur32
.globl read_\name
read_\name:
    cmp dword ptr [rsi+\cur],ebp
    je hit_\name
    add \cur,4
    cmp rcx,\cur
    jne active_\name
    jmp miss_\name
    .cfi_endproc
.endm
helper econ_category,rdx,edx,c.bin
helper econ_resource,rdi,edi,r.bin
.section .note.GNU-stack,"",@progbits
