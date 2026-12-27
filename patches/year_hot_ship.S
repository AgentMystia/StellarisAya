/* One choice before the first key. Neither query may inspect the other
 * one's data. The relocated middle retains all original loads in order.
 */
.intel_syntax noprefix
#include "frames.inc"
#include "motion.inc"

.section .site_ship_a,"ax",@progbits
    imul r9,r11,4
    cmp r11d,63
#ifdef SHORT_AL
    jg .Lgate
    xor r8d,r8d
    xor eax,eax
.Lshort:
    cmp dword ptr [rcx+rax],edx
    je .Lfound
    add al,4
    cmp r9,rax
    jne .Lshort
    .byte 0xeb,0x43                 /* jmp 0x1ca2b53 */
    xor r8d,r8d
    .byte 0xeb,0x3e                 /* jmp 0x1ca2b53 */
#else
    jg .Lrelay
    xor r8d,r8d
    xor eax,eax
    .byte 0x66,0x90
#include "scalar.inc"
.Lrelay:
    jmp .Lgate
#endif
.Lfound:

.section .fast,"ax",@progbits
lookup_ship_a:
    original_frame ship_a
#ifndef SHORT_AL
.Lempty:
    xor r8d,r8d
    jmp ship_a_miss
    .org 25,0x90
.Lgate:
    jle .Lempty
#else
    .org 27,0x90
.Lgate:
#endif
    xor r8d,r8d
    xor eax,eax
    .org 32,0x90
.Lfirst:
#include "anchor_a.inc"
    jmp .Lbody_first
    .org 32+0x15,0x90
first_hit:
#include "middle.inc"
    .org 32+0x100,0x90
.Lsecond:
#include "anchor_b.inc"
    jmp .Lbody_second
    .org 32+0x110,0x90
#include "collision.inc"
    .org 32+0x137,0x90
    jmp 0x1ca2c37
    .org 32+0x13f,0x90
second_hit:
    jmp 0x1ca2c3f
    .org 32+0x174,0x90
second_miss:
    jmp 0x1ca2c74
    .set first_miss,.Lfirst+0x53

#include "grouped.inc"
search first,  rcx, edx, rax, eax, r9,  r9d,  .Lfirst,  .fast, 512
search second, rcx, edx, rdi, edi, r11, r11d, .Lsecond, .fast, 896
    .cfi_endproc
.section .note.GNU-stack,"",@progbits
