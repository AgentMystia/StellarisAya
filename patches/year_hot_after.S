/* The first read, conditional hit, increment and full equality check all
 * stay at their original addresses. A successful hit keeps the original
 * second search as well. Only a real non-final miss selects this page. */
.intel_syntax noprefix
#include "frames.inc"
#include "motion.inc"

.section .site_empty,"ax",@progbits
    .byte 0x7e,0x63                    /* jle 0x1ca2b4e */

.section .site_ship_a,"ax",@progbits
    jne .Ldispatch
    .byte 0xeb,0x3f                    /* jmp 0x1ca2b53 */
    nop

.section .fast,"ax",@progbits
lookup_ship_a:
    original_frame ship_a
#include "long.inc"
    .org 439,0x90
.Ldispatch:
    cmp r11d,63
    .byte 0x7f,0x43                    /* jg 0x5910200 */
    cmp r9,rax
    .org 448,0x90
.Lshort:
    cmp dword ptr [rcx+rax],edx
    je ship_a_hit
    add rax,4
    cmp r9,rax
    jne .Lshort
    jmp ship_a_miss

#include "search.inc"
