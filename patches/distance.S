/* Each signed 32-bit offset table is in the original read-only image.
   For the two same-class arms, the first arithmetic block overwrites
   both the dispatch register and all status flags before any access.
   Copy only the named intervals in verification/distance.py. */
.intel_syntax noprefix
.section .distance,"ax",@progbits
.Lbase:
.macro at addr
    .org .Lbase+(\addr-0x25b7920)
.endm
.macro pad addr
    .org .Lbase+(\addr-0x25b7920),0x90
.endm
.macro direct tag, byte, zero, three
    .set .Lzero_\tag, .Lbase+(\zero-0x25b7920)
    .set .Lthree_\tag, .Lbase+(\three-0x25b7920)
#if ZERO
    jz .Lzero_\tag
#endif
#if THREE
    cmp \byte, 3
    je .Lthree_\tag
    jmp .Llookup_\tag
#else
    nop
#endif
.endm

    at 0x25b79c5
    lea ebp,[rbp+1]     /* Keep ZF from OR, with the same 32-bit wrap. */
    direct across, bl, 0x25b79d4, 0x25b7a10
#if THREE
    pad 0x25b79d4
    at 0x25b79ea
.Llookup_across:
    movsxd rbx,[r14+rbx*4]
    jmp .Lfinish_across
    pad 0x25b79f0
    at 0x25b7a09
.Lfinish_across:
    add rbx,r14
    jmp rbx
    pad 0x25b7a10
    at 0x25b7a54
.Llookup_forward:
    movsxd rcx,[r10+rcx*4]
    add rcx,r10
    jmp rcx
    pad 0x25b7a60
#endif
    at 0x25b7ac4
    direct forward, cl, 0x25b7ad0, 0x25b7b10
#if THREE
    pad 0x25b7ad0
    at 0x25b7b55
.Llookup_back:
    movsxd rbx,[r8+rbx*4]
    add rbx,r8
    jmp rbx
    pad 0x25b7b60
#endif
    at 0x25b7bb9
    direct back, bl, 0x25b7bc5, 0x25b7c00
#if THREE
    pad 0x25b7bc5
#endif
.section .note.GNU-stack,"",@progbits
