/* Keep the first PREFIX unsuccessful iterations in the original loop.
 * Kept as a separate source so that the measured Y8/Y16 images remain
 * reproducible. The builder supplies the verified Y8 grouped body. */
.intel_syntax noprefix
#include "frames.inc"
#include "motion.inc"

.section .site_combine,"ax",@progbits
    imul rbx,rsi,4
    xor edx,edx
    jmp .Lcombine_read
    nop
.Lcombine_test:
    cmp rbx,rdx
    je combine_miss
.Lcombine_read:
    cmp dword ptr [rdi+rdx],ecx
    je .Lcombine_hit
    add rdx,4
    cmp edx,4*PREFIX
    jle .Lcombine_test
    jmp lookup_combine
.Lcombine_hit:

.section .site_ship_a,"ax",@progbits
    imul r9,r11,4
    xor r8d,r8d
    xor eax,eax
    jmp .Lfirst_read
    nop
.Lfirst_test:
    cmp r9,rax
    .byte 0x74,0x53                 /* je 0x1ca2b53 */
.Lfirst_read:
    cmp dword ptr [rcx+rax],edx
    je .Lfirst_found
    add rax,4
    cmp eax,4*PREFIX
    jle .Lfirst_test
    .byte 0x66,0x90
    /* The original JLE on a nonpositive table count also lands here.
     * It forwards true, whereas a long-table miss forwards false. */
    jmp lookup_ship_a
.Lfirst_found:

/* An empty or missing relation makes both compared pointers equal.
 * Reuse the ten bytes recovered after this calculation for the second
 * scan's full bound check. Every data access keeps its address and PC. */
.section .site_relation,"ax",@progbits
    lea eax,[rax+r10+1]
    cdqe
    imul rcx,rax,12
    add rcx,r9
    mov rax,rcx
    .byte 0xeb,0x4f                 /* jmp 0x1ca2c2d */
    nop
    cmp r11,rdi
    .byte 0x75,0x1c                 /* jne 0x1ca2c00 */
    jmp ship_b_miss

.section .site_ship_b,"ax",@progbits
    add rdi,4
    cmp edi,4*PREFIX
    .byte 0x7e,0xd1                 /* jle 0x1ca2bdf */
    .byte 0xeb,0x27                 /* jmp 0x1ca2c37 */
.section .site_empty,"ax",@progbits
    jmp lookup_ship_b

#include "grouped.inc"
search ship_a, rcx, edx, rax, eax, r9, r9d, 0x1ca2b00, .fast, 0
search ship_b, rcx, edx, rdi, edi, r11, r11d, 0x1ca2c00, .fast, 512
search combine, rdi, ecx, rdx, edx, rbx, ebx, 0xa37dd0, .fast, 1536
.section .note.GNU-stack,"",@progbits
