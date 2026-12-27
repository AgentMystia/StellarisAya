/* Static Linux 4.6.2 paths. All pointers and counters are invocation-local. */
#ifdef FILTER
/* Pairwise disjointness guard shared by the guarded filter copies.
   A1 and A2 are the two destination descriptor ranges that the loop
   reads or writes: the data-pointer cell, capacity and length of each
   vector. B is the source descriptor, T the definition-table cell, K
   the key slots and R/S the destination and source rows. Only r8-r11,
   rcx, rdx and the flags are written; the original loop entry writes
   rcx and rdx before reading them and the epilogue restores only the
   callee-saved registers. r12 = n and r13 = 0 stay untouched. Any
   failure jumps to \slow with r12 = n; the caller shifts it there.
   The expansion falls through to the next instruction. */
.macro FILTER_GUARD slow
    lea rdx, [r12*8]
    add rdx, rdx              /* n * 16 */
    lea rcx, [rip+definition_table]
    mov r8, [rbp+0x10]        /* K */
    lea r11, [r8+r12*4]
    lea r9, [rbp+0x10]        /* A1 */
    lea r10, [rbp+0x20]
    cmp r11, r9
    jbe 1f
    cmp r10, r8
    jbe 1f
    jmp \slow
1:
    lea r9, [rbp+0x38]        /* A2 */
    lea r10, [rbp+0x48]
    cmp r11, r9
    jbe 2f
    cmp r10, r8
    jbe 2f
    jmp \slow
2:
    lea r9, [r14+0x38]        /* B */
    lea r10, [r14+0x48]
    cmp r11, r9
    jbe 3f
    cmp r10, r8
    jbe 3f
    jmp \slow
3:
    lea r10, [rcx+8]          /* T */
    cmp r11, rcx
    jbe 4f
    cmp r10, r8
    jbe 4f
    jmp \slow
4:
    mov r9, [rbp+0x38]        /* R */
    lea r10, [r9+rdx]
    cmp r11, r9
    jbe 5f
    cmp r10, r8
    jbe 5f
    jmp \slow
5:
    mov r9, [r14+0x38]        /* S */
    lea r10, [r9+rdx]
    cmp r11, r9
    jbe 6f
    cmp r10, r8
    jbe 6f
    jmp \slow
6:
    mov r9, [rbp+0x38]        /* R */
    lea r10, [r9+rdx]
    lea r8, [rbp+0x10]        /* A1 */
    lea r11, [rbp+0x20]
    cmp r10, r8
    jbe 7f
    cmp r11, r9
    jbe 7f
    jmp \slow
7:
    lea r8, [rbp+0x38]        /* A2 */
    lea r11, [rbp+0x48]
    cmp r10, r8
    jbe 8f
    cmp r11, r9
    jbe 8f
    jmp \slow
8:
    lea r8, [r14+0x38]        /* B */
    lea r11, [r14+0x48]
    cmp r10, r8
    jbe 9f
    cmp r11, r9
    jbe 9f
    jmp \slow
9:
    lea r8, [rcx+8]           /* T */
    cmp r10, rcx
    jbe 10f
    cmp r8, r9
    jbe 10f
    jmp \slow
10:
    mov r8, [r14+0x38]        /* S */
    lea r11, [r8+rdx]
    cmp r10, r8
    jbe 11f
    cmp r11, r9
    jbe 11f
    jmp \slow
11:
    lea r9, [rbp+0x10]        /* A1 */
    lea r10, [rbp+0x20]
    cmp r11, r9
    jbe 12f
    cmp r10, r8
    jbe 12f
    jmp \slow
12:
    lea r9, [rbp+0x38]        /* A2 */
    lea r10, [rbp+0x48]
    cmp r11, r9
    jbe 13f
    cmp r10, r8
    jbe 13f
    jmp \slow
13:
    lea r9, [r14+0x38]        /* B */
    lea r10, [r14+0x48]
    cmp r11, r9
    jbe 14f
    cmp r10, r8
    jbe 14f
    jmp \slow
14:
    lea r9, [rcx+8]           /* T */
    cmp r11, rcx
    jbe 15f
    cmp r9, r8
    jbe 15f
    jmp \slow
15:
    lea r8, [r14+0x38]        /* B */
    lea r11, [r14+0x48]
    lea r9, [rbp+0x10]        /* A1 */
    lea r10, [rbp+0x20]
    cmp r11, r9
    jbe 16f
    cmp r10, r8
    jbe 16f
    jmp \slow
16:
    lea r9, [rbp+0x38]        /* A2 */
    lea r10, [rbp+0x48]
    cmp r11, r9
    jbe 17f
    cmp r10, r8
    jbe 17f
    jmp \slow
17:
    lea r9, [rcx+8]           /* T */
    cmp r11, rcx
    jbe 18f
    cmp r9, r8
    jbe 18f
    jmp \slow
18:
    lea r8, [rbp+0x10]        /* A1 */
    lea r9, [rbp+0x20]
    lea r10, [rcx+8]          /* T */
    cmp r9, rcx
    jbe 19f
    cmp r10, r8
    jbe 19f
    jmp \slow
19:
    lea r8, [rbp+0x38]        /* A2 */
    lea r9, [rbp+0x48]
    cmp r9, rcx
    jbe 20f
    cmp r10, r8
    jbe 20f
    jmp \slow
20:
.endm


/* 0xa2acb0 has cleared both vectors and reserved capacity. No callbacks
   occur until a growth request. The v11 path first runs the cheap capacity,
   empty-output and eight-row checks, then proves that every destination
   store is disjoint from every source read and from the two destination
   descriptors. Only then may it hoist the four pointers. A forged or
   borrowed layout that violates the invariant, and every shorter input,
   rejoins the original loop, which re-reads each pointer and length for
   every row. FAST_COPY is the scalar ordered loop with hoisted pointers;
   GROUP_COPY is the measured four-row variant that v11 does not select. */
.section .site_filter,"ax",@progbits
    jmp lookup_filter
.section .fast,"ax",@progbits
.p2align 5
lookup_filter:
    original_frame filter
#ifdef GROUP_COPY
    xor r13d, r13d
    cmp r12d, [rbp+0x18]
    jg .Lv11_filter_slow
    cmp r12d, [rbp+0x40]
    jg .Lv11_filter_slow
    mov ecx, [rbp+0x1c]
    or ecx, [rbp+0x44]
    jne .Lv11_filter_slow
    cmp r12d, 8
    jb .Lv11_filter_slow
    FILTER_GUARD .Lv11_filter_slow
    /* Hoist every pointer. The guard proved no store can change them. */
    shl r12, 4
    xor edx, edx
    mov r8, [rbp+0x10]
    mov r9, [rbp+0x38]
    mov rdi, [r14+0x38]
    mov rax, [rip+definition_table]
    .p2align 4
.Lv11_copy_group:
    lea rcx, [r13+64]
    cmp rcx, r12
    ja .Lv11_copy_tail
    /* Load four rows and their four signed definition flags before any
       store. xmm0-3 hold rows, xmm4-7 hold the extracted keys. */
    movups xmm0, [rdi+r13]
    movups xmm1, [rdi+r13+16]
    movups xmm2, [rdi+r13+32]
    movups xmm3, [rdi+r13+48]
    movhlps xmm4, xmm0
    movd esi, xmm4
    movsxd rsi, esi
    movhlps xmm4, xmm1
    movd ecx, xmm4
    movsxd rcx, ecx
    movhlps xmm4, xmm2
    movd r10d, xmm4
    movsxd r10, r10d
    movhlps xmm4, xmm3
    movd r11d, xmm4
    movsxd r11, r11d
    movq xmm4, rsi
    movq xmm5, rcx
    movq xmm6, r10
    movq xmm7, r11
    imul rsi, rsi, 0xb0
    mov esi, [rax+rsi+0x9c]
    movd xmm8, esi
    movq rsi, xmm4
    imul rcx, rcx, 0xb0
    mov ecx, [rax+rcx+0x9c]
    movd xmm9, ecx
    movq rcx, xmm5
    imul r10, r10, 0xb0
    mov r10d, [rax+r10+0x9c]
    movd xmm10, r10d
    movq r10, xmm6
    imul r11, r11, 0xb0
    mov r11d, [rax+r11+0x9c]
    movd xmm11, r11d
    movq r11, xmm7
    /* Publish each accepted row in the original order: key, key length,
       record, record length. */
    movd ecx, xmm8
    test ecx, r15d
    je 16f
    test ecx, ebx
    jne 16f
    mov [r8+rdx*4], esi
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm0
    add r9, 16
    mov [rbp+0x44], edx
16:
    add r13, 16
    movd ecx, xmm9
    test ecx, r15d
    je 17f
    test ecx, ebx
    jne 17f
    movq rcx, xmm5
    mov [r8+rdx*4], ecx
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm1
    add r9, 16
    mov [rbp+0x44], edx
17:
    add r13, 16
    movd ecx, xmm10
    test ecx, r15d
    je 18f
    test ecx, ebx
    jne 18f
    movq r10, xmm6
    mov [r8+rdx*4], r10d
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm2
    add r9, 16
    mov [rbp+0x44], edx
18:
    add r13, 16
    movd ecx, xmm11
    test ecx, r15d
    je 19f
    test ecx, ebx
    jne 19f
    movq r11, xmm7
    mov [r8+rdx*4], r11d
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm3
    add r9, 16
    mov [rbp+0x44], edx
19:
    add r13, 16
    jmp .Lv11_copy_group
.Lv11_copy_tail:
    cmp r13, r12
    je .Lv11_copy_done
    movups xmm0, [rdi+r13]
    movhlps xmm1, xmm0
    movd esi, xmm1
    movsxd rcx, esi
    imul rcx, rcx, 0xb0
    mov ecx, [rax+rcx+0x9c]
    test ecx, r15d
    je 20f
    test ecx, ebx
    jne 20f
    mov [r8+rdx*4], esi
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm0
    add r9, 16
    mov [rbp+0x44], edx
20:
    add r13, 16
    cmp r12, r13
    jne .Lv11_copy_tail
.Lv11_copy_done:
    jmp filter_hit
.Lv11_filter_slow:
    shl r12, 4
    jmp filter_miss
    .cfi_endproc
#elif defined(FAST_COPY)
    /* The cheap capacity, empty-output and short-input checks come first,
       so small copies never pay for the alias guard; no store happens
       before it. Inputs of at least eight rows run the ordered copy with
       every pointer hoisted: the guard proved that no store can change a
       later read. Shorter inputs rejoin the original loop, which needs no
       alias assumption at all. */
    xor r13d, r13d
    cmp r12d, [rbp+0x18]
    jg .Lhoist_slow
    cmp r12d, [rbp+0x40]
    jg .Lhoist_slow
    mov ecx, [rbp+0x1c]
    or ecx, [rbp+0x44]
    jne .Lhoist_slow
    cmp r12d, 8
    jb .Lhoist_slow
#ifdef STACK_GUARD
    /* The native loop snapshots even rejected rows at rsp+0x10. Keep
       its two helper calls if any array might see this frame or spills. */
    mov r8, [rbp+0x10]
    lea r10, [r12*4+199]
    lea r11, [r8+r12*4+127]
    sub r11, rsp
    cmp r11, r10
    jb .Lhoist_slow
    lea rdx, [r12*8]
    add rdx, rdx
    lea r10, [rdx+199]
    mov r8, [rbp+0x38]
    lea r11, [r8+rdx+127]
    sub r11, rsp
    cmp r11, r10
    jb .Lhoist_slow
    mov r8, [r14+0x38]
    lea r11, [r8+rdx+127]
    sub r11, rsp
    cmp r11, r10
    jb .Lhoist_slow
#endif
    FILTER_GUARD .Lhoist_slow
    shl r12, 4
    xor edx, edx
    mov r8, [rbp+0x10]
    mov r9, [rbp+0x38]
    mov rdi, [r14+0x38]
    mov rax, [rip+definition_table]
    .p2align 4
.Lhoist_next:
    movups xmm0, [rdi+r13]
    movhlps xmm1, xmm0
    movd esi, xmm1
    movsxd rcx, esi
    imul rcx, rcx, 0xb0
    mov ecx, [rax+rcx+0x9c]
    test ecx, r15d
    je .Lhoist_step
    test ecx, ebx
    jne .Lhoist_step
    mov [r8+rdx*4], esi
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm0
    add r9, 16
    mov [rbp+0x44], edx
.Lhoist_step:
    add r13, 16
    cmp r12, r13
    jne .Lhoist_next
    jmp filter_hit
.Lhoist_slow:
    shl r12, 4
    jmp filter_miss
    .cfi_endproc
#elif defined(ORDERED_COPY)
    /* n is a positive, zero-extended int32. At most one element of each
       vector can be produced per input. An empty destination with room for
       n elements needs no capacity branch or helper call inside the loop.
       Preserve the input snapshot, two mask tests and four stores in order.
       In particular, never read a later row ahead of a possible alias. */
    xor r13d, r13d
    cmp r12d, [rbp+0x18]
    jg .Lcopy_slow
    cmp r12d, [rbp+0x40]
    jg .Lcopy_slow
    mov ecx, [rbp+0x1c]
    or ecx, [rbp+0x44]
    jne .Lcopy_slow
    shl r12, 4
    xor edx, edx
    mov r8, [rbp+0x10]
    mov r9, [rbp+0x38]
    .p2align 4
.Lcopy_next:
    mov rdi, [r14+0x38]
    movups xmm0, [rdi+r13]
    movhlps xmm1, xmm0
    movd esi, xmm1
    movsxd rcx, esi
    imul rcx, rcx, 0xb0
    mov ecx, [rax+rcx+0x9c]
    test ecx, r15d
    je .Lcopy_step
    test ecx, ebx
    jne .Lcopy_step
    mov [r8+rdx*4], esi
    inc edx
    mov [rbp+0x1c], edx
    movups [r9], xmm0
    add r9, 16
    mov [rbp+0x44], edx
    mov rax, [rip+definition_table]
.Lcopy_step:
    add r13, 16
    cmp r12, r13
    jne .Lcopy_next
    jmp filter_hit
.Lcopy_slow:
    shl r12, 4
    jmp filter_miss
    .cfi_endproc
    /* Leave the other verified blocks at their original addresses. */
    .org lookup_filter + 0x1a7, 0x90
#else
    xor r13d, r13d
    cmp r12d, 4
    jb .Lfilter_slow
    cmp r15d, -1
    jne .Lfilter_slow
    test ebx, ebx
    jne .Lfilter_slow
    cmp r12d, [rbp+0x18]
    jg .Lfilter_slow
    cmp r12d, [rbp+0x40]
    jg .Lfilter_slow
    mov ecx, [rbp+0x1c]
    or ecx, [rbp+0x44]
    jne .Lfilter_slow
    mov rdi, [r14+0x38]
    mov r8, [rbp+0x10]
    mov r9, [rbp+0x38]
    shl r12, 4
    xor edx, edx
    /* Keep independent definition reads in flight while checking four
       consecutive records. No write until the complete group passes. */
    lea rcx, [rdi+r12]
    lea rsi, [r9+r12]
    cmp rcx, r9
    jbe 1f
    cmp rsi, rdi
    ja filter_miss
1:
    cmp rcx, r8
    jbe 2f
    mov rsi, r12
    shr rsi, 2
    add rsi, r8
    cmp rsi, rdi
    ja filter_miss
2:
    .p2align 5
.Lfilter_groups:
    movsxd rcx, dword ptr [rdi+r13+8]
    movsxd rsi, dword ptr [rdi+r13+24]
    movsxd r10, dword ptr [rdi+r13+40]
    movsxd r11, dword ptr [rdi+r13+56]
    imul rcx, rcx, 0xb0
    imul rsi, rsi, 0xb0
    imul r10, r10, 0xb0
    imul r11, r11, 0xb0
    cmp dword ptr [rax+rcx+0x9c], 0
    je filter_miss
    cmp dword ptr [rax+rsi+0x9c], 0
    je filter_miss
    cmp dword ptr [rax+r10+0x9c], 0
    je filter_miss
    cmp dword ptr [rax+r11+0x9c], 0
    je filter_miss
    movups xmm0, [rdi+r13]
    movups xmm1, [rdi+r13+16]
    movups xmm2, [rdi+r13+32]
    movups xmm3, [rdi+r13+48]
    movaps xmm4, xmm0
    movaps xmm5, xmm2
    shufps xmm4, xmm1, 0xaa
    shufps xmm5, xmm3, 0xaa
    shufps xmm4, xmm5, 0x88
    movups [r8+rdx*4], xmm4
    add edx, 4
    mov [rbp+0x1c], edx
    movups [r9+r13], xmm0
    movups [r9+r13+16], xmm1
    movups [r9+r13+32], xmm2
    movups [r9+r13+48], xmm3
    mov [rbp+0x44], edx
    add r13, 64
    cmp r13, r12
    je filter_hit
    lea rcx, [r13+64]
    cmp rcx, r12
    jbe .Lfilter_groups
    .p2align 5
.Lfilter_loop:
    movsxd rsi, dword ptr [rdi+r13+8]
    imul rcx, rsi, 0xb0
    cmp dword ptr [rax+rcx+0x9c], 0
    je filter_miss
    movups xmm0, [rdi+r13]
    mov [r8+rdx*4], esi
    inc edx
    mov [rbp+0x1c], edx
    movups [r9+r13], xmm0
    mov [rbp+0x44], edx
    add r13, 16
    cmp r13, r12
    jne .Lfilter_loop
    jmp filter_hit
.Lfilter_slow:
    shl r12, 4
    jmp filter_miss
    .cfi_endproc
#endif
#endif

#ifdef LINKS
/* Move one already-retained modifier, preserving all five field widths
   and the sentinel transfer. The release call still uses the original
   ownership check. Reallocation takes the untouched helper path. */
.section .site_link,"ax",@progbits
    jmp lookup_link
.section .fast,"ax",@progbits
.p2align 5
lookup_link:
    original_frame link
    mov esi, [r13+0x14]
    lea rcx, [rsp+0xf]
    cmp esi, [r13+0x10]
    jae link_miss
    mov rdi, [r13+8]
    mov rdx, rsi
    shl rdx, 5
    add rdi, rdx
    mov r8, [rsp+0x30]
    mov r9d, [rsp+0x1c]
    movzx r10d, byte ptr [rcx]
    mov [rdi], rax
    mov [rdi+8], r8
    mov rdx, [rsp+0x10]
    mov [rdi+0x10], rdx
    lea rdx, [rip+null_link]
    mov [rsp+0x10], rdx
    mov [rdi+0x18], r9d
    mov [rdi+0x1c], r10b
    inc esi
    mov [r13+0x14], esi
    jmp link_hit
    .cfi_endproc
#endif

#ifdef READ_AHEAD
/* CURRENT_ROWS only examines the current element in release and retain.
   Other versions read a later in-bounds pointer for PREFETCHT0, which is
   a non-faulting cache hint. Reload the actual object and its vtable
   at the original iteration. Only the exact bare RET at 0xa35030 can
   bypass the call. Stay in the loop only across these empty calls and
   rejoin with the native offset of the last row or the first real call.
   Refcounts and recursive destruction remain native. */
.section .site_release_hint,"ax",@progbits
    jmp lookup_release_hint
.section .fast,"ax",@progbits
.p2align 5
lookup_release_hint:
    original_frame release_hint
#ifdef EXACT_RELEASE
    /* All three +0x60 slots are R_X86_64_RELATIVE pointers to the
       one-instruction RET in read-only relocated tables. Test the vptr
       already loaded for this row. Unknown slots are never probed. */
.Ldrop_next:
    mov rdi, [r12+rbx]
    mov rax, [rdi]
    lea rsi, [rip+static_release+(0x4561b28-0xa35030)]
    cmp rax, rsi
    jne .Ldrop_other
.Ldrop_empty:
    /* CALL followed by RET leaves this word even after RSP is restored. */
    lea rsi, [rip+release_hint_hit]
    mov [rsp-8], rsi
    mov rsi, r15                /* restore before any next-row fault */
    add rbx, 32
    cmp r13, rbx
    jne .Ldrop_next
    jmp release_hint_hit+9     /* after the same ADD, CMP, JNE */
.Ldrop_other:
    lea rsi, [rip+static_release+(0x45861b8-0xa35030)]
    cmp rax, rsi
    je .Ldrop_empty
    lea rsi, [rip+static_release+(0x44f32a8-0xa35030)]
    cmp rax, rsi
    je .Ldrop_empty
    /* Restore even the flags at the original call. The first iteration
       follows XOR EBX,EBX. Other iterations follow CMP R13,RBX. */
    mov rsi, r15
    test rbx, rbx
    je release_hint_miss
    cmp r13, rbx
    jmp release_hint_miss
#else
    lea rsi, [rip+static_release]
.Ldrop_next:
#ifndef CURRENT_ROWS
    lea rax, [rbx+16*32]
    cmp rax, r13
    jae 1f
    mov rax, [r12+rax]
    prefetcht0 [rax]
1:
#endif
    mov rdi, [r12+rbx]
    mov rax, [rdi]
    cmp [rax+0x60], rsi
    jne release_hint_miss
    add rbx, 32
    cmp rbx, r13
    jne .Ldrop_next
    sub rbx, 32
    mov rsi, r15
    jmp release_hint_hit
#endif
    .cfi_endproc
#endif

#ifdef MERGE_APPEND
/* Same paired tail insertion on a missing unit-scale merge. Construct
   {int64, int32, 0} with the original zero padding for the second array.
   Rejoin before marking the definition as used. */
.section .site_merge_append,"ax",@progbits
    jmp lookup_merge_append
.section .fast,"ax",@progbits
.p2align 5
lookup_merge_append:
    original_frame merge_append
    mov rdi, [rsp+0x50]
#ifdef STACK_GUARD
    mov r8, [r12+0x10]
    lea r8, [r8+rsi*4]
    mov r9d, [r12+0x44]
    shl r9, 4
    add r9, [r12+0x38]
    apart r8, 4, r12, 16, 16, .Lmerge_slow
    apart r8, 4, r12, 56, 16, .Lmerge_slow
    apart r9, 16, r12, 16, 16, .Lmerge_slow
    apart r9, 16, r12, 56, 16, .Lmerge_slow
    apart r14, 16, r12, 16, 16, .Lmerge_slow
    apart r14, 16, r12, 56, 16, .Lmerge_slow
    apart r8, 4, r14, 0, 16, .Lmerge_slow
    apart r9, 16, r14, 0, 16, .Lmerge_slow
    apart r8, 4, r9, 0, 16, .Lmerge_slow
    apart r8, 4, rsp, -128, 216, .Lmerge_slow
    apart r9, 16, rsp, -128, 216, .Lmerge_slow
#ifdef PRECISE_READS
    /* All remaining rows [r14,r15) must miss the native helper stack,
       including the return address consumed before the next iteration. */
    lea r11, [r15+127]
    sub r11, rsp
    lea r10, [r15+215]
    sub r10, r14
    cmp r11, r10
    jb .Lmerge_slow
#else
    apart r14, 16, rsp, -128, 216, .Lmerge_slow
#endif
    lea r10, [r12+8]
    cmp rdi, r10
    jne .Lmerge_slow
    lea r10, [r12+0x30]
    cmp [rsp+0x48], r10
    jne .Lmerge_slow
#elif defined(FAST_COPY) || defined(GROUP_COPY)
    /* Same descriptor/payload alias guard as the copy loop, split into
       the two descriptor ranges A1 and A2 so that ordinary inline
       storage is not rejected. K is the one key slot, R the one record
       slot and B the 16-byte source record. On failure only r8-r11 and
       the flags differ. */
    mov r8, [r12+0x10]
    lea r11, [r8+rsi*4]
    lea r8, [r11+4]
    lea r9, [r12+0x10]
    lea r10, [r12+0x20]
    cmp r8, r9
    jbe 1f
    cmp r10, r11
    jbe 1f
    jmp merge_append_miss
1:
    lea r9, [r12+0x38]
    lea r10, [r12+0x48]
    cmp r8, r9
    jbe 2f
    cmp r10, r11
    jbe 2f
    jmp merge_append_miss
2:
    lea r9, [r14]
    lea r10, [r14+16]
    cmp r8, r9
    jbe 3f
    cmp r10, r11
    jbe 3f
    jmp merge_append_miss
3:
    mov r9, [r12+0x38]
    mov r10d, [r12+0x44]
    shl r10, 4
    lea r10, [r9+r10]
    lea r9, [r10+16]
    cmp r8, r10
    jbe 4f
    cmp r9, r11
    jbe 4f
    jmp merge_append_miss
4:
    lea r8, [r12+0x10]
    lea r11, [r12+0x20]
    cmp r9, r8
    jbe 5f
    cmp r11, r10
    jbe 5f
    jmp merge_append_miss
5:
    lea r8, [r12+0x38]
    lea r11, [r12+0x48]
    cmp r9, r8
    jbe 6f
    cmp r11, r10
    jbe 6f
    jmp merge_append_miss
6:
    lea r8, [r14]
    lea r11, [r14+16]
    cmp r9, r8
    jbe 7f
    cmp r11, r10
    jbe 7f
    jmp merge_append_miss
7:
    lea r8, [r12+0x10]
    lea r9, [r12+0x20]
    lea r10, [r14]
    lea r11, [r14+16]
    cmp r11, r8
    jbe 8f
    cmp r9, r10
    jbe 8f
    jmp merge_append_miss
8:
    lea r8, [r12+0x38]
    lea r9, [r12+0x48]
    cmp r11, r8
    jbe 9f
    cmp r9, r10
    jbe 9f
    jmp merge_append_miss
9:
#endif
    cmp esi, [r12+0x18]
    jae merge_append_miss
    mov edx, [r12+0x44]
    cmp edx, [r12+0x40]
    jae merge_append_miss
    mov rdi, [r12+0x10]
    mov ecx, [rsp+0x18]
    mov [rdi+rsi*4], ecx
    inc esi
    mov [r12+0x1c], esi
    mov rdi, [r12+0x38]
    mov rax, [r14]
    mov rsi, rdx
    shl rsi, 4
    mov [rdi+rsi], rax
#ifdef FIELD_STORES
    /* Match the ordinary no-growth helper at 0xa382b1 and 0xa382b5,
       including the intermediate state before the padding is cleared. */
    mov dword ptr [rdi+rsi+8], ecx
    mov dword ptr [rdi+rsi+12], 0
#else
    mov [rdi+rsi+8], rcx
#endif
    inc edx
    mov [r12+0x44], edx
    jmp merge_append_hit
#ifdef STACK_GUARD
.Lmerge_slow:
    jmp merge_append_miss
#endif
    .cfi_endproc
#endif

#ifdef VISIBILITY
/* Inline the ordinary one-byte visibility getter. Rejoin before the
   check for children. Other methods and all traversal stay native. */
.section .site_visibility,"ax",@progbits
    jmp lookup_visibility
.section .fast,"ax",@progbits
.p2align 5
lookup_visibility:
    original_frame visibility
    mov [rsp+0x10], rdi
    test rdi, rdi
    je visibility_miss
#ifdef EXACT_VISIBILITY
    /* Reuse the caller's own saved receiver. Keep RAX intact until its
       native load, including the cross-page fault path. */
    and edi, 0xfff
    cmp edi, 4095-0xb9
    mov rdi, [rsp+0x10]
    ja visibility_miss
    mov rax, [rdi]
    lea rdi, [rip+visible_getter]
    cmp [rax+0x80], rdi
    jne .Lvisibility_call
    /* Match the CALL's stack word and TEST's flags. The accepted getter
       reads one byte in the same mapped page and preserves the upper RAX. */
    lea rdi, [rip+visibility_hit]
    mov [rsp-8], rdi
    mov rdi, [rsp+0x10]
    test rdi, rdi
    mov al, [rdi+0xb9]
    jmp visibility_hit
.Lvisibility_call:
    /* Keep the captured vptr. The native call rereads its RELRO slot. */
    mov rdi, [rsp+0x10]
    test rdi, rdi
    jmp visibility_hit-6
#else
#ifdef PRECISE_READS
    /* If the getter could touch a second page, retain its native call
       frame and fault site. No child or sibling loads precede the call. */
    mov ecx, edi
    and ecx, 0xfff
    cmp ecx, 4095-0xb9
    ja visibility_miss
#endif
    mov rax, [rdi]
#ifdef GUARD_HINT
    /* Unknown implementations need not have the ordinary child layout. */
    lea rcx, [rip+visible_getter]
    cmp [rax+0x80], rcx
    jne visibility_miss
#ifndef PRECISE_READS
#ifdef CHILD_PREFETCH
    /* The traversal first recurses into +0x80. The original reads this
       field unconditionally after the getter check, so the hint cannot
       observe a different lifetime or type. */
    mov rcx, [rdi+0x80]
    prefetcht0 [rcx]
    prefetcht0 [rcx+0x78]
    prefetcht0 [rcx+0x80]
    prefetcht0 [rcx+0xb9]
#endif
    mov rdx, [rdi+0x78]
#endif
#else
    mov rdx, [rdi+0x78]
    lea rcx, [rip+visible_getter]
#endif
#ifndef PRECISE_READS
    prefetcht0 [rdx]
    prefetcht0 [rdx+0x78]
    prefetcht0 [rdx+0xb9]
#endif
#ifndef GUARD_HINT
    cmp [rax+0x80], rcx
    jne visibility_miss
#endif
    mov al, [rdi+0xb9]
    jmp visibility_hit
#endif
    .cfi_endproc
#endif

#ifdef VALIDATE
.section .rodata,"a",@progbits
.p2align 5
eligible:
#include "trigger_slots.inc"

/* With profiling off and the ordinary validator, a constant zero scope
   mask makes 0x1038ee0 return true without reading the scope. Keep the
   real trigger call, including its original unwind and cleanup sites. */
.section .site_validate,"ax",@progbits
    jmp lookup_validate
.section .fast,"ax",@progbits
.p2align 5
lookup_validate:
    original_frame validate
    /* The profiling branch and the lifetime of its local object are
       entirely native. A live profiler always takes the native check. */
    mov rax, [rbx]
    mov rdi, rbx
    test r15, r15
    jne validate_miss
    /* The loader makes this vtable area read-only after relocation.
       First check the full 64-bit distance. Then compare the complete
       key, not just the bucket. Collisions use the original validator. */
    lea rcx, [rip+vtable_start]
    mov rdx, rax
    sub rdx, rcx
    cmp rdx, MAX_TRIGGER_OFFSET
    ja validate_miss
    imul r8d, edx, TRIGGER_FACTOR
    shr r8d, 24
    lea rcx, [rip+eligible]
    cmp [rcx+r8*4], edx
    jne validate_miss
    jmp validate_hit
    .cfi_endproc
#endif

#ifdef RETAIN
/* These two methods each return their argument without touching memory.
   Carry the append position through consecutive identity returns. Publish
   each row and the new length before considering the next source object.
   A reference count, custom name or allocation takes the original calls. */
.section .site_retain,"ax",@progbits
    jmp lookup_retain
.section .fast,"ax",@progbits
.p2align 5
lookup_retain:
    original_frame retain
    mov ecx, [r13+0x14]
    mov r9, rcx
    shl r9, 5
    add r9, [r13+8]
    lea r8, [rip+null_link]
.Lretain_next:
#ifndef CURRENT_ROWS
    lea rbx, [r15+16*32]
    cmp rbx, r14
    jae 1f
    mov rbx, [rbx]
    prefetcht0 [rbx]
1:
#endif
    mov rbx, [r15]
    mov r12, [r15+8]
    mov ebp, [r15+0x18]
    mov rdi, [r15+0x10]
    mov rax, [rdi]
    lea rdx, [rip+name_identity]
    cmp [rax+8], rdx
    jne retain_miss
    mov rax, [rbx]
    lea rdx, [rip+static_retain]
    cmp [rax+0x58], rdx
    jne retain_miss
    cmp ecx, [r13+0x10]
    jae retain_miss
    movzx edx, byte ptr [r15+0x1c]
    mov [r9], rbx
    mov [r9+8], r12
    mov [r9+0x10], rdi
    mov [rsp+0x10], r8
    mov [r9+0x18], ebp
    mov [r9+0x1c], dl
    inc ecx
    mov [r13+0x14], ecx
    add r9, 32
    add r15, 32
    cmp r15, r14
    jne .Lretain_next
    sub r15, 32
    mov rax, r8
    mov rdi, r8
    jmp retain_hit
    .cfi_endproc
#endif

#ifdef ROOTS
/* For positive n >= 2, choose a power of two above sqrt(n), then take
   one exact Newton step using shifts. The result is >= floor(sqrt(n)).
   Keep the original n/2 estimate on signed out-of-domain inputs. */
.macro root_seed site, input
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.section .fast,"ax",@progbits
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx, \input
    test rdx, rdx
    jle 1f
    mov rsi, rcx
    bsr rcx, rdx
    shr ecx, 1
    inc ecx
    mov eax, 1
    shl rax, cl
    shr rdx, cl
    add rdx, rax
    shr rdx, 1
    mov rcx, rsi
    jmp \site\()_hit
1:
    shr rdx, 1
    jmp \site\()_miss
    .cfi_endproc
.endm
root_seed root_a, rdi
root_seed root_b, rcx
root_seed root_c, rcx
#endif

#ifdef MARK
/* This is an ordinary (unlocked) definition flag.
   When the bit was already set, the OR would write back an identical word.
   Keep the original width and actual OR on every transition. Flags are dead
   at both continuations; no synchronization operation is removed. */
.macro mark_used site
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.section .fast,"ax",@progbits
.p2align 5
lookup_\site:
    original_frame \site
    test dword ptr [rax+rcx+0xa8], 0x20000000
    jnz \site\()_hit
    or dword ptr [rax+rcx+0xa8], 0x20000000
    jmp \site\()_miss
    .cfi_endproc
.endm
mark_used mark_merge
mark_used mark_scale
#endif

#ifdef UI_HINT
/* The 0x360d570 update loop holds a fixed array and end offset. Read
   only an in-bounds pointer for a hint, then re-read the current entry.
   The flags, callbacks and their order remain those of the original loop. */
.section .site_update_hint,"ax",@progbits
    jmp lookup_update_hint
.text
.p2align 4
lookup_update_hint:
    original_frame update_hint
    lea rbx, [r13+16*8]
    cmp rbx, rbp
    jae 1f
    mov rbx, [r15+rbx]
    prefetcht0 [rbx+8]
1:
    mov rbx, [r15+r13]
    cmp byte ptr [rbx+8], 0
    jne update_hint_hit
    jmp update_hint_miss
    .cfi_endproc
#endif

#ifdef LOGIC
/* The uninstrumented, zero-mask entry only dispatches slot 4 after a
   constant successful validation. Reuse the native CALL of slot 2 with
   an adjusted base. Neither the object itself nor its vptr is changed.
   The AND context propagation/cleanup branch is deliberately separate. */
.macro logical_child site
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.text
.p2align 5
lookup_\site:
    original_frame \site
.ifc \site,and_child
    mov rdi, rbx
.endif
.ifc \site,or_head
#ifdef TRIGGER_PREFETCH
    mov rcx, [rdi+0x78]
    mov rdi, [rcx]
#else
    mov rax, [rdi+0x78]
    mov rdi, [rax]
#endif
.endif
.ifc \site,or_next
#ifdef TRIGGER_PREFETCH
    mov rcx, [r12+0x78]
    mov rdi, [rcx+rbx*8]
#else
    mov rax, [r12+0x78]
    mov rdi, [rax+rbx*8]
#endif
.endif
    mov rax, [rdi]
#ifdef TRIGGER_PREFETCH
    /* Prefetch only the next array slot's pointer, guarded by the
       original upper bound and the current capacity. No child is
       evaluated, called or dereferenced ahead of its turn. */
.ifc \site,and_child
    lea rcx, [r14+1]
    cmp rcx, r12
    jae 9f
    cmp [rbp+0x84], ecx
    jle 9f
    mov rdx, [rbp+0x78]
    prefetcht0 [rdx+rcx*8]
.endif
.ifc \site,or_head
    cmp r15, 1
    jbe 9f
    mov rdx, [rcx+8]
    prefetcht0 [rdx]
.endif
.ifc \site,or_next
    lea rdx, [rbx+1]
    cmp rdx, r15
    jae 9f
    cmp [r12+0x84], edx
    jle 9f
    mov rdx, [rcx+rdx*8]
    prefetcht0 [rdx]
.endif
9:
#endif
    cmp byte ptr [rip+profile_enabled], 0
    jne \site\()_miss
    lea rcx, [rip+vtable_start]
    mov rdx, rax
    sub rdx, rcx
    cmp rdx, MAX_TRIGGER_OFFSET
    ja \site\()_miss
    imul r8d, edx, TRIGGER_FACTOR
    shr r8d, 24
    lea rcx, [rip+eligible]
    cmp [rcx+r8*4], edx
    jne \site\()_miss
    add rax, 0x10
.ifc \site,and_child
    mov rsi, r15
.endif
    jmp \site\()_hit
    .cfi_endproc
.endm
logical_child and_child
logical_child or_head
logical_child or_next
#endif
