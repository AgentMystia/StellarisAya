/* Linked at the original PIE RVAs. No new imports, writable storage or CPU
   feature beyond the SSE2 baseline. All paths rejoin the original instructions
   before value clamping, command validation, UI callbacks or RNG use. */
.intel_syntax noprefix
#include "frames.inc"

#ifdef STACK_GUARD
/* Two nonempty spans [a,a+n), [b+off,b+off+m) overlap iff the unsigned
   distance from the second start to the first last byte is < n+m-1.
   All lengths are small compared with the address space. The common
   disjoint case falls through regardless of allocation order. */
.macro apart a, n, b, off, m, miss
    lea r11, [\a + \n - 1 - (\off)]
    sub r11, \b
    cmp r11, \n + \m - 1
    jb \miss
.endm
#endif

#ifdef NAME_LENGTH
/* Only the four-byte CMOVA at 0x107620f is replaced. The preceding SUB
   tested the complete 64-bit lengths. A prefix cannot make different
   lengths equal. Keep the native bcmp, validity check and membership
   call at their original PCs for all possible matches. */
.section .site_rarity, "ax", @progbits
    jne . - (0x107620f - 0x10761f7)
    xchg ax, ax
#elif defined(RARITY)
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
#ifndef STACK_GUARD
.section .site_extract, "ax", @progbits
    movhlps xmm1, xmm0
    movd ecx, xmm1
    movsxd rcx, ecx
    mov [rsp + 0x0c], ecx
#endif
.section .site_append, "ax", @progbits
    jmp append_pair
.text
.p2align 4
append_pair:
    original_frame append
    mov esi, [rbp + 0x1c]
    cmp esi, [rbp + 0x18]
    jae .Lappend_miss
    mov edx, [rbp + 0x44]
    cmp edx, [rbp + 0x40]
    jae .Lappend_miss
    mov rdi, [rbp + 0x10]
#ifdef STACK_GUARD
    lea r8, [rdi+rsi*4]
    mov r9, rdx
    shl r9, 4
    add r9, [rbp+0x38]
    apart r8, 4, rbp, 16, 56, .Lappend_miss
    apart r9, 16, rbp, 16, 56, .Lappend_miss
    apart r8, 4, rsp, -128, 200, .Lappend_miss
    apart r9, 16, rsp, -128, 200, .Lappend_miss
    /* A previous native insertion may have overwritten a spilled pointer. */
    lea r10, [rbp+8]
    cmp [rsp+0x40], r10
    jne .Lappend_miss
    lea r10, [rbp+0x30]
    cmp [rsp+0x38], r10
    jne .Lappend_miss
#ifdef PRECISE_READS
    /* The two native calls spill return addresses below RSP. A later
       input row in that range can observe those stores even when the
       destination slots are disjoint. R12 and R13 are byte offsets. */
    lea r10, [r13+16]
    cmp r12, r10
    jbe .Lappend_ready
    mov r11, [r14+0x38]
    lea r11, [r11+r12+127]
    sub r11, rsp
    lea r10, [r12+199]
    cmp r11, r10
    jb .Lappend_miss
.Lappend_ready:
#endif
#elif defined(FAST_COPY) || defined(GROUP_COPY)
    /* Both helpers re-read the other descriptor after each store. Keep
       the combined insertion only when neither payload slot touches the
       two-vector descriptor range. This also makes the filter loop's
       original fallback behave like the unmodified helpers. */
    mov r8, [rbp+0x38]
    lea r9, [rdi+rsi*4]        /* the one key slot */
    lea r10, [r9+4]
    lea r11, [rdx*8]           /* the one record slot */
    add r11, r11
    add r11, r8
    lea r8, [rbp+0x10]
    cmp r10, r8
    jbe 1f
    lea r8, [rbp+0x48]
    cmp r8, r9
    jbe 1f
    jmp .Lappend_miss
1:
    lea r9, [r11+16]
    lea r10, [rbp+0x10]
    cmp r9, r10
    jbe 2f
    lea r10, [rbp+0x48]
    cmp r10, r11
    jbe 2f
    jmp .Lappend_miss
2:
#endif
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
.Lappend_miss:
#ifndef STACK_GUARD
    movaps [rsp + 0x10], xmm0
#endif
    mov rdi, [rsp + 0x40]
    jmp append_miss
    .cfi_endproc
#endif

#ifndef PRECISE_READS
/* The three combine misses used to land on an unconditional jump. Its
   destination has the same stack rule, register inputs and continuation.
   Other callers still use the jump at the original insertion site. */
.macro search_miss site, branch
#ifdef DIRECT_MERGE
    .ifc \site,combine
        \branch lookup_merge_append
        .exitm
    .endif
#endif
    \branch \site\()_miss
.endm

/* Each equality lane is 0 or -1. Signed packing preserves those values
   and puts the lanes in ascending address order. BSF on the nonzero
   byte mask gives the first matching lane, even with duplicates. The
   last load ends at the array's exact end, overlapping only known
   nonmatches. No alignment or additional ISA requirement. */
.macro packed_block site, src, off, end, bytes
    .p2align 4
1:
    movdqu xmm1, [\src + \off]
    movdqu xmm2, [\src + \off + 16]
    .if \bytes == 64
        movdqu xmm3, [\src + \off + 32]
        movdqu xmm4, [\src + \off + 48]
    .endif
    pcmpeqd xmm1, xmm0
    pcmpeqd xmm2, xmm0
    packssdw xmm1, xmm2
    .if \bytes == 64
        pcmpeqd xmm3, xmm0
        pcmpeqd xmm4, xmm0
        packssdw xmm3, xmm4
        packsswb xmm1, xmm3
    .endif
    pmovmskb r10d, xmm1
    test r10d, r10d
    jnz 2f
    add \off, \bytes
    lea r10, [\off + \bytes]
    cmp r10, \end
    jbe 1b
    cmp \end, \off
    search_miss \site, je
    lea \off, [\end - \bytes]
    jmp 1b
2:
    bsf r10d, r10d
    .if \bytes == 64
        lea \off, [\off + r10*4]
    .else
        lea \off, [\off + r10*2]
    .endif
    cmp \off, \off
    jmp \site\()_hit
.endm

.macro scan32 site, src, key, off, end, literal=0, wide=0
    .section .site_\site, "ax", @progbits
    jmp lookup_\site
    .section .fast,"ax",@progbits
    .p2align 5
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
        jb 4f
        packed_block \site, \src, \off, \end, 64
    .endif
4:
    packed_block \site, \src, \off, \end, 32
3:
    cmp dword ptr [\src + \off], \key
    je \site\()_hit
    add \off, 4
    cmp \end, \off
    jne 3b
    search_miss \site, jmp
    .cfi_endproc
.endm

/* Keep the v8 reduction for the two economy scans. If any lane matches,
   replay the original scalar search from that block, preserving first-match
   order even with duplicate IDs. All lengths and offsets are in bytes.
   Positive length and initial offset 0 are set by the original preheader.
   R10 and XMM0..4 are dead on these edges (SysV caller-saved). */
.macro economic_ids site, src, key, off, end
    .section .site_\site, "ax", @progbits
    jmp lookup_\site
    .section .fast,"ax",@progbits
    .p2align 5
lookup_\site:
    original_frame \site
    cmp \end, 32
    jb 3f
    movd xmm0, \key
    pshufd xmm0, xmm0, 0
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
economic_ids econ_category, rsi, ebp, rdx, rcx
economic_ids econ_resource, rsi, ebp, rdi, rcx
#endif
#ifdef MODIFIERS
scan32 combine, rdi, ecx, rdx, rbx, 0, 1
scan32 scale, rcx, eax, rdi, rdx
scan32 ship_a, rcx, edx, rax, r9, 0, 1
scan32 ship_b, rcx, edx, rdi, r11, 0, 1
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
#endif /* !PRECISE_READS */
#include "year.S"

#ifdef SERIAL_SCANS
/* Current row only. After the initial bound check, end holds the last
   start offset with a complete group available. Each scalar compare
   branches immediately on a match, including in the partial tail.
   Restore both original cursors with LEA, preserving the successful
   CMP's flags. A miss retains the native CMP end,off flags. */
.macro serial_scan site, size, base, key, off, end, scale, step, simd=1
.section .site_\site,"ax",@progbits
    jmp lookup_\site
.ifc \site,flag
.text
.else
.section .fast,"ax",@progbits
.endif
#ifndef PRECISE_READS
.p2align 4
#endif
lookup_\site:
    original_frame \site
    .ifc \site,combine
#ifdef MERGE_PREFETCH
        /* The merge loop is latency-bound on the definition-table load at
           0xa37d89. R14 is the current 16-byte source entry, R15 its end,
           RAX the table base. Prefetch the next entry's flags before the
           current scan; the hint has no architectural effect. R10 is dead
           here and the scan below does not read it. */
        lea r10, [r14+0x10]
        cmp r10, r15
        jae 1f
        movsxd r10, dword ptr [r14+0x18]
        imul r10, r10, 0xb0
        prefetcht0 [rax+r10+0x9c]
1:
#endif
    .endif
#ifdef SIMD_SCANS
    .if \simd
    /* A full block consumes eight keys. In v18 the probe consumes a
       separate key, leaving eight or more for the first vector load. */
#ifdef SINGLE_PASS
    cmp \end, 9*\step
#else
    cmp \end, 8*\step
#endif
    jb 7f
    /* Use the wide loads only when the whole declared range stays in one
       page. The first element is read with the stock compare: a hit keeps
       the stock flags and cursors, a miss proves the page is readable. A
       range that crosses a page keeps the stock scalar loop, so an
       unreadable future page still faults at the first unreadable byte. */
    lea r10, [\base + \end*\scale]
    lea r10, [r10 - 1]
    xor r10, \base
    and r10, -4096
    jnz 7f
    cmp \size ptr [\base], \key
    je \site\()_hit
#ifdef SINGLE_PASS
    add \off, \step
#endif
    sub \end, 8*\step
    .ifc \size,word
        movzx r10d, \key
    .else
        mov r10d, \key
    .endif
    movd xmm0, r10d
    .ifc \size,word
        pshuflw xmm0, xmm0, 0
    .endif
    pshufd xmm0, xmm0, 0
6:
    .ifc \size,word
        movdqu xmm1, [\base + \off*\scale]
        pcmpeqw xmm1, xmm0
        pmovmskb r10d, xmm1
    .else
        movdqu xmm1, [\base + \off*\scale]
        movdqu xmm2, [\base + \off*\scale + 16]
        pcmpeqd xmm1, xmm0
        pcmpeqd xmm2, xmm0
        packssdw xmm1, xmm2
        pmovmskb r10d, xmm1
    .endif
    test r10d, r10d
    jnz 5f
    add \off, 8*\step
    cmp \off, \end
    jbe 6b
    lea \end, [\end + 8*\step]
    cmp \end, \off
    je \site\()_miss
7:
    cmp \size ptr [\base + \off*\scale], \key
    je \site\()_hit
    add \off, \step
    cmp \end, \off
    jne 7b
    jmp \site\()_miss
5:
    bsf r10d, r10d
    .ifc \size,word
        shr r10d, 1
        add \off, r10
    .else
        .if \step == 1
            shr r10d, 1
            add \off, r10
        .else
            lea \off, [\off + r10*2]
        .endif
    .endif
#ifdef SINGLE_PASS
    /* The selected lane compared equal. Subtracting equal operands
       gives the same six arithmetic flags at every operand width. */
    cmp \off, \off
#else
    cmp \size ptr [\base + \off*\scale], \key
#endif
    lea \end, [\end + 8*\step]
    jmp \site\()_hit
.else
#endif
    /* Four ordered comparisons replace each previously wide site in
       v20. The existing ordered sites retain their eight-way unroll. */
    .set .Llanes_\site, 8
#ifdef QUAD_SCANS
    .if \simd
        .set .Llanes_\site, 4
    .endif
#endif
#ifdef EXACT_CURSOR
    /* A branch into the retained stock suffix can resume at any cursor.
       Keep the stock one-at-a-time loop, including modulo-2^64 wrap. */
    test \off, \off
    jnz 7f
#endif
    cmp \end, .Llanes_\site*\step
    jb 7f
    sub \end, .Llanes_\site*\step
    .p2align 4
6:
    .irp lane,0,1,2,3,4,5,6,7
    .if \lane < .Llanes_\site
        cmp \size ptr [\base + \off*\scale + \lane*\scale*\step], \key
        je .Lfound_\site\()_\lane
    .endif
    .endr
    add \off, .Llanes_\site*\step
    cmp \off, \end
    jbe 6b
    lea \end, [\end+.Llanes_\site*\step]
    cmp \end, \off
    je \site\()_miss
7:
    cmp \size ptr [\base + \off*\scale], \key
    je \site\()_hit
    add \off, \step
    cmp \end, \off
    jne 7b
    jmp \site\()_miss
    .irp lane,7,6,5,4,3,2,1
    .if \lane < .Llanes_\site
.Lfound_\site\()_\lane:
        lea \off, [\off+\lane*\step]
        jmp 8f
    .endif
    .endr
.Lfound_\site\()_0:
8:
    lea \end, [\end+.Llanes_\site*\step]
    jmp \site\()_hit
#ifdef SIMD_SCANS
.endif
#endif
    .cfi_endproc
.endm

#ifdef PRECISE_READS
/* No wider loads or re-reading of a tail, even when the requested
   element precedes an inaccessible byte. Keep the stock miss edges. */
#ifdef ORDERED_FLAG
/* A swap-remove followed by append may move a global flag past a
   reader. Preserve the original instruction boundary between keys. */
serial_scan flag, word, rdx, bx, rax, rcx, 2, 1, simd=0
#else
serial_scan flag, word, rdx, bx, rax, rcx, 2, 1
#endif
serial_scan econ_category, dword, rsi, ebp, rdx, rcx, 1, 4
serial_scan econ_resource, dword, rsi, ebp, rdi, rcx, 1, 4
serial_scan combine, dword, rdi, ecx, rdx, rbx, 1, 4
serial_scan scale, dword, rcx, eax, rdi, rdx, 1, 4
serial_scan ship_a, dword, rcx, edx, rax, r9, 1, 4
serial_scan ship_b, dword, rcx, edx, rdi, r11, 1, 4
serial_scan cap_dd, dword, rcx, 0xdd, rdx, rax, 1, 4
serial_scan cap_de, dword, rsi, 0xde, rdx, rcx, 1, 4
serial_scan cap_fc, dword, rsi, 0xfc, rdi, rdx, 1, 4
serial_scan cap_179, dword, rsi, 0x179, rdi, rdx, 1, 4
serial_scan cost_1, dword, rdx, ebp, rcx, rax, 1, 4
serial_scan cost_2, dword, rdx, ebp, rcx, rax, 1, 4
serial_scan cost_3, dword, rdx, ebp, rcx, rax, 1, 4
serial_scan cost_4, dword, rdx, r14d, rcx, rax, 1, 4
serial_scan cost_5, dword, rdx, ebp, rcx, rax, 1, 4
#endif
serial_scan scan_11e3870, dword, rsi, edx, rcx, rax, 4, 1
serial_scan scan_148fd70, dword, rsi, edx, rcx, rax, 4, 1, simd=0
serial_scan scan_e9dff0, dword, rcx, edx, rbx, rax, 1, 4, simd=0
serial_scan scan_1730e70, word, rsi, ax, rdx, rcx, 2, 1
serial_scan scan_1a85ce0, dword, rdx, 0x104, rsi, rcx, 1, 4, simd=0
serial_scan scan_13777f0, dword, rbx, 0x74, rcx, rax, 1, 4, simd=0
serial_scan scan_1436e80, dword, r15, edx, rbx, rcx, 1, 4, simd=0
serial_scan scan_1802450, dword, rdx, r13d, rcx, rax, 1, 4, simd=0
serial_scan scan_1a85850, dword, rdi, 0x216, rbp, rdx, 1, 4, simd=0
serial_scan scan_1802d40, dword, rdx, r13d, rcx, rax, 1, 4, simd=0
serial_scan scan_f6bb00, dword, rcx, 2, rdx, rax, 1, 4, simd=0
serial_scan scan_1a85990, dword, rsi, 0x241, rdx, rcx, 1, 4, simd=0
serial_scan scan_de0710, dword, rsi, ecx, rdx, rax, 1, 4, simd=0
serial_scan scan_fc3ec0, dword, rsi, ecx, rdx, rax, 1, 4, simd=0
serial_scan scan_1c24b10, dword, rsi, 0x243, rdx, rcx, 1, 4, simd=0
serial_scan scan_de93f0, dword, rsi, ecx, rdx, rax, 1, 4, simd=0
serial_scan scan_1446530, dword, rcx, 0x1bf, rdx, rax, 1, 4, simd=0
serial_scan scan_deafa0, dword, rsi, ecx, rdx, rax, 1, 4, simd=0
serial_scan scan_fc1ce0, dword, rsi, ecx, rdx, rax, 1, 4, simd=0
serial_scan scan_1a02cf0, dword, rax, esi, rdi, rdx, 1, 4, simd=0
#endif

#ifdef UI_PREFETCH
/* The 0x360d570 window-update loop walks an array of row pointers with
   base r15, byte offset r13 and declared byte end rbp. A row is skipped
   when the byte at +8 is nonzero or the byte at +9 is zero; otherwise the
   stock code at update_prefetch_miss updates it. The v11 hint read the
   pointer PREFETCH_ROWS rows ahead before the current row's own load and
   could fault where the original would still have run a callback.
   Here both stock compares run first, so any fault on the current row
   happens at the stock address with the stock registers and flags. Only
   on a skipped row is the later slot read, and only when its offset is
   inside the declared end and it lies on the 4 KiB page of the slot just
   read, so that page is already known readable; the two PREFETCHT0 hints
   never fault. The stock loop head then replaces r13, rdx, rcx and the
   flags before any of them is read. */
.section .site_update_prefetch,"ax",@progbits
    jmp lookup_update_prefetch
.section .fast,"ax",@progbits
.p2align 4
lookup_update_prefetch:
    original_frame update_prefetch
    mov rbx, qword ptr [r15+r13]
    cmp byte ptr [rbx+8], 0
    jne 1f
    cmp byte ptr [rbx+9], 0
    je 1f
    jmp update_prefetch_miss
1:
    lea rdx, [r13+8*(PREFETCH_ROWS+1)]
    cmp rdx, rbp
    jae 2f
    lea rcx, [r15+r13]
    mov rdx, rcx
    and rdx, 0xfff
    cmp rdx, 4096-8*(PREFETCH_ROWS+1)
    jae 2f
    mov rdx, qword ptr [rcx+8*(PREFETCH_ROWS+1)]
    prefetcht0 [rdx]
    prefetcht0 [rdx+8]
2:
    jmp update_prefetch_hit
    .cfi_endproc
#endif

.section .note.GNU-stack,"",@progbits
