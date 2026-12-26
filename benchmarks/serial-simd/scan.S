/* Standalone micro-benchmark kernels for the serial-scan experiment.
   These are NOT the shipped fast pages; they mirror the current v13
   scalar unrolled block and two candidate SIMD shapes. All take
   rdi=base, esi=key, rdx=off, rcx=end (element indices), and return the
   first matching element index or -1. They do not model the caller's
   end-cursor restore; the harness only checks the returned index. */
.intel_syntax noprefix
.text
.globl scan_scalar, scan_simd, scan_simd4

scan_scalar:
    cmp rcx, 8
    jb .Ls_tail
    sub rcx, 8
.Ls_loop:
    cmp dword ptr [rdi+rdx*4], esi
    je .Ls_found0
    cmp dword ptr [rdi+rdx*4+4], esi
    je .Ls_found1
    cmp dword ptr [rdi+rdx*4+8], esi
    je .Ls_found2
    cmp dword ptr [rdi+rdx*4+12], esi
    je .Ls_found3
    cmp dword ptr [rdi+rdx*4+16], esi
    je .Ls_found4
    cmp dword ptr [rdi+rdx*4+20], esi
    je .Ls_found5
    cmp dword ptr [rdi+rdx*4+24], esi
    je .Ls_found6
    cmp dword ptr [rdi+rdx*4+28], esi
    je .Ls_found7
    add rdx, 8
    cmp rdx, rcx
    jbe .Ls_loop
    lea rcx, [rcx+8]
    cmp rcx, rdx
    je .Ls_miss
.Ls_tail:
    cmp dword ptr [rdi+rdx*4], esi
    je .Ls_hit
    add rdx, 1
    cmp rcx, rdx
    jne .Ls_tail
.Ls_miss:
    mov rax, -1
    ret
.Ls_found7:
    add rdx, 7
    jmp .Ls_hit
.Ls_found6:
    add rdx, 6
    jmp .Ls_hit
.Ls_found5:
    add rdx, 5
    jmp .Ls_hit
.Ls_found4:
    add rdx, 4
    jmp .Ls_hit
.Ls_found3:
    add rdx, 3
    jmp .Ls_hit
.Ls_found2:
    add rdx, 2
    jmp .Ls_hit
.Ls_found1:
    add rdx, 1
.Ls_found0:
.Ls_hit:
    mov rax, rdx
    ret

scan_simd:
    cmp rcx, 8
    jb .Lm_tail
    sub rcx, 8
    movd xmm0, esi
    pshufd xmm0, xmm0, 0
.Lm_loop:
    movdqu xmm1, [rdi+rdx*4]
    movdqu xmm2, [rdi+rdx*4+16]
    pcmpeqd xmm1, xmm0
    pcmpeqd xmm2, xmm0
    packssdw xmm1, xmm2
    pmovmskb r8d, xmm1
    test r8d, r8d
    jnz .Lm_found
    add rdx, 8
    cmp rdx, rcx
    jbe .Lm_loop
    lea rcx, [rcx+8]
    cmp rcx, rdx
    je .Lm_miss
.Lm_tail:
    cmp dword ptr [rdi+rdx*4], esi
    je .Lm_hit
    add rdx, 1
    cmp rcx, rdx
    jne .Lm_tail
.Lm_miss:
    mov rax, -1
    ret
.Lm_found:
    bsf r8d, r8d
    shr r8d, 1
    add rdx, r8
.Lm_hit:
    mov rax, rdx
    ret

scan_simd4:
    cmp rcx, 8
    jb .L4_tail
    sub rcx, 8
    movd xmm0, esi
    pshufd xmm0, xmm0, 0
.L4_loop:
    movdqu xmm1, [rdi+rdx*4]
    pcmpeqd xmm1, xmm0
    pmovmskb r8d, xmm1
    test r8d, r8d
    jnz .L4_found1
    movdqu xmm2, [rdi+rdx*4+16]
    pcmpeqd xmm2, xmm0
    pmovmskb r8d, xmm2
    test r8d, r8d
    jnz .L4_found2
    add rdx, 8
    cmp rdx, rcx
    jbe .L4_loop
    lea rcx, [rcx+8]
    cmp rcx, rdx
    je .L4_miss
.L4_tail:
    cmp dword ptr [rdi+rdx*4], esi
    je .L4_hit
    add rdx, 1
    cmp rcx, rdx
    jne .L4_tail
.L4_miss:
    mov rax, -1
    ret
.L4_found1:
    bsf r8d, r8d
    shr r8d, 2
    add rdx, r8
    jmp .L4_hit
.L4_found2:
    bsf r8d, r8d
    shr r8d, 2
    add rdx, 4
    add rdx, r8
.L4_hit:
    mov rax, rdx
    ret

.section .note.GNU-stack,"",@progbits
