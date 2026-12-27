/* Signed byte continuation on existing modifier IDs. At exhaustion or
 * a byte sign boundary re-check the full value before any new read. */
.intel_syntax noprefix
#include "frames.inc"
#include "motion.inc"

.section .site_combine,"ax",@progbits
    cmp bl,dl
    .byte 0x7f,0xf3                 /* jg 0xa37dd0 */
    jmp lookup_combine
    nop

.section .site_count,"ax",@progbits
    .byte 0x7e,0x10                 /* jle 0x1ca2afb */
.section .site_ship_a,"ax",@progbits
    imul r9,r11,4
    xor r8d,r8d
    xor eax,eax
    jmp .Lfirst_read
    nop
.Lfirst_relay:
    jmp lookup_ship_a
.Lfirst_read:
    cmp dword ptr [rcx+rax],edx
    je .Lfirst_found
    add rax,4
    cmp r9b,al
    jg .Lfirst_read
    cmp r9,rax
    .byte 0x74,0x40                 /* je 0x1ca2b53 */
    jmp .Lfirst_relay
.Lfirst_found:

.section .site_relation,"ax",@progbits
    lea eax,[rax+r10+1]
    cdqe
    imul rcx,rax,12
    add rcx,r9
    mov rax,rcx
    .byte 0xeb,0x4f
    nop
    cmp r11,rdi
    .byte 0x75,0x53                 /* jne 0x1ca2c37 */
    jmp ship_b_miss

.section .site_ship_b,"ax",@progbits
    cmp r11b,dil
    .byte 0x7f,0xf2                 /* jg 0x1ca2c00 */
    .byte 0xeb,0xcf                 /* jmp 0x1ca2bdf */
.section .site_empty,"ax",@progbits
    jmp lookup_ship_b

#include "grouped.inc"
search ship_a, rcx, edx, rax, eax, r9, r9d, 0x1ca2b00, .fast, 0
search ship_b, rcx, edx, rdi, edi, r11, r11d, 0x1ca2c00, .fast, 512
search combine, rdi, ecx, rdx, edx, rbx, ebx, 0xa37dd0, .fast, 1536
.section .note.GNU-stack,"",@progbits
