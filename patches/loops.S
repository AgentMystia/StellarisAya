/* Linked at the original PIE RVAs. No new imports, writable storage or CPU
   feature beyond the SSE2 baseline. All paths rejoin the original instructions
   before value clamping, command validation, UI callbacks or RNG use. */
.intel_syntax noprefix
#include "frames.inc"

#ifdef RARITY
.section .site_rarity, "ax", @progbits
    mov rdi, [rax + 0x40]
    mov esi, ebx
    mov rdx, [rsp + 0x30]
    mov rcx, [rsp + 0x38]
    mov r8, [rsp + 0x18]
    call first_named
    test rax, rax
    jz rarity_miss
    mov r14, rax
    jmp rarity_hit
#endif

#ifdef APPEND
/* 0xa2acb0, unit multiplier. The caller has just loaded the entire 16 byte
   record into XMM0. At these two call sites the insertion
   positions are the current lengths. For non-full arrays the insert helpers
   write at the end, increment length and immediately exit their shift loops.
   Keep both original calls if either buffer needs growth. */
/* Use the key from the same 16-byte load as the data. The stack copy
   of the record is needed only at the reallocation slow path. */
.section .site_extract, "ax", @progbits
    movhlps xmm1, xmm0
    movd ecx, xmm1
    movsxd rcx, ecx
    mov [rsp + 0x0c], ecx
.section .site_append, "ax", @progbits
    jmp append_pair
.text
.p2align 4
append_pair:
    original_frame append
    mov esi, [rbp + 0x1c]
    cmp esi, [rbp + 0x18]
    jae 1f
    mov edx, [rbp + 0x44]
    cmp edx, [rbp + 0x40]
    jae 1f
    mov rdi, [rbp + 0x10]
    mov ecx, [rsp + 0x0c]
    mov [rdi + rsi*4], ecx
    inc esi
    mov [rbp + 0x1c], esi
    mov rdi, [rbp + 0x38]
    mov rcx, rdx
    shl rcx, 4
    movups [rdi + rcx], xmm0
    inc edx
    mov [rbp + 0x44], edx
    jmp append_hit
1:
    movaps [rsp + 0x10], xmm0
    mov rdi, [rsp + 0x40]
    jmp append_miss
    .cfi_endproc
#endif

/* Search eight or sixteen 32-bit IDs per block. If any lane matches,
   replay the original scalar search from that block, preserving first-match
   order even with duplicate IDs. All lengths and offsets are in bytes.
   Positive length and initial offset 0 are set by the original preheader.
   R10 and XMM0..4 are dead on these edges (SysV caller-saved). */
.macro scan32 site, src, key, off, end, literal=0, wide=0
    .section .site_\site, "ax", @progbits
    jmp lookup_\site
    .text
    .p2align 4
lookup_\site:
    original_frame \site
    cmp \end, 32
    jb 3f
    .if \literal
    mov r10d, \key
    movd xmm0, r10d
    .else
    movd xmm0, \key
    .endif
    pshufd xmm0, xmm0, 0
    .if \wide
    cmp \end, 64
    jb 1f
2:
    movdqu xmm1, [\src + \off]
    movdqu xmm2, [\src + \off + 16]
    movdqu xmm3, [\src + \off + 32]
    movdqu xmm4, [\src + \off + 48]
    pcmpeqd xmm1, xmm0
    pcmpeqd xmm2, xmm0
    pcmpeqd xmm3, xmm0
    pcmpeqd xmm4, xmm0
    por xmm1, xmm2
    por xmm3, xmm4
    por xmm1, xmm3
    pmovmskb r10d, xmm1
    test r10d, r10d
    jnz 3f
    add \off, 64
    lea r10, [\off + 64]
    cmp r10, \end
    jbe 2b
    sub r10, 32
    cmp r10, \end
    ja 4f
    .endif
1:
    movdqu xmm1, [\src + \off]
    movdqu xmm2, [\src + \off + 16]
    pcmpeqd xmm1, xmm0
    pcmpeqd xmm2, xmm0
    por xmm1, xmm2
    pmovmskb r10d, xmm1
    test r10d, r10d
    jnz 3f
    add \off, 32
    lea r10, [\off + 32]
    cmp r10, \end
    jbe 1b
4:
    cmp \end, \off
    je \site\()_miss
3:
    cmp dword ptr [\src + \off], \key
    je \site\()_hit
    add \off, 4
    cmp \end, \off
    jne 3b
    jmp \site\()_miss
    .cfi_endproc
.endm

#ifdef ECONOMY
scan32 econ_category, rsi, ebp, rdx, rcx, 0, 1
scan32 econ_resource, rsi, ebp, rdi, rcx, 0, 1
#endif
#ifdef MODIFIERS
scan32 combine, rdi, ecx, rdx, rbx
scan32 scale, rcx, eax, rdi, rdx
scan32 ship_a, rcx, edx, rax, r9
scan32 ship_b, rcx, edx, rdi, r11
#endif
#ifdef CAPACITY
scan32 cap_dd, rcx, 0xdd, rdx, rax, 1
scan32 cap_de, rsi, 0xde, rdx, rcx, 1
scan32 cap_fc, rsi, 0xfc, rdi, rdx, 1
scan32 cap_179, rsi, 0x179, rdi, rdx, 1
#endif
#ifdef COSTS
scan32 cost_1, rdx, ebp, rcx, rax
scan32 cost_2, rdx, ebp, rcx, rax
scan32 cost_3, rdx, ebp, rcx, rax
scan32 cost_4, rdx, r14d, rcx, rax
scan32 cost_5, rdx, ebp, rcx, rax
#endif

#ifdef FLAGS
.section .site_flag, "ax", @progbits
    jmp lookup_flag
.text
.p2align 4
lookup_flag:
    original_frame flag
    cmp ecx, 8
    jb 3f
    movd xmm0, ebx
    pshuflw xmm0, xmm0, 0
    pshufd xmm0, xmm0, 0
1:
    movdqu xmm1, [rdx + rax*2]
    pcmpeqw xmm1, xmm0
    pmovmskb r10d, xmm1
    test r10d, r10d
    jnz 3f
    add rax, 8
    lea r10, [rax + 8]
    cmp r10, rcx
    jbe 1b
    cmp rcx, rax
    je flag_miss
3:
    cmp word ptr [rdx + rax*2], bx
    je flag_hit
    add rax, 1
    cmp rcx, rax
    jne 3b
    jmp flag_miss
    .cfi_endproc
#endif
.section .note.GNU-stack,"",@progbits
