/* All three callers have a byte cursor and a positive count scaled by four.
   The preceding DWORD has succeeded. Keep one CMP per key, including tails. */
.intel_syntax noprefix
.text
#define SPAN (4*WIDTH)
.macro scan label, base, cur, low, end, key
.globl scan_\label
.type scan_\label,@function
scan_\label:
    cmp \end,\cur
    je miss_\label
    sub \end,\cur
    lea \cur,[\base+\cur+SPAN-1]
.Lguard_\label:
    test \low,4096-SPAN
    jz .Ledge_\label
    sub \end,SPAN
    jb .Lshort_\label
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i < WIDTH
        cmp dword ptr [\cur-SPAN+1+4*\i],\key
        je .Lfound_\label\()_\i
    .endif
    .endr
    add \cur,SPAN
    jmp .Lguard_\label
.Lshort_\label:
    add \end,SPAN
.Ledge_\label:
    sub \cur,SPAN-4
    test \end,\end
    je .Lrestore_\label
.Ltail_\label:
    test \low,4092
    jz .Lrestore_\label
    cmp dword ptr [\cur-3],\key
    je .Llast_\label
    add \cur,4
    sub \end,4
    jne .Ltail_\label
.Lrestore_\label:
    sub \cur,\base
    sub \cur,3
    add \end,\cur
    cmp \end,\cur
    jne head_\label
    jmp miss_\label
.Llast_\label:
    sub \cur,\base
    sub \cur,3
    add \end,\cur
    cmp \cur,\cur
    jmp hit_\label
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \i < WIDTH
.Lfound_\label\()_\i:
        .if WIDTH-\i > 13
        sub \cur,4
        add \end,4
        .else
        sub \cur,4*(WIDTH-\i)-1
        add \end,4*(WIDTH-\i)
        .if \i < WIDTH-1
            jmp .Ldone_\label
        .endif
        .endif
    .endif
    .endr
.Ldone_\label:
    sub \cur,\base
    add \end,\cur
    cmp \cur,\cur
    jmp hit_\label
.size scan_\label,.-scan_\label
.endm
scan dd,rcx,rdx,edx,rax,0xdd
.org 512,0x90
scan de,rsi,rdx,edx,rcx,0xde
.org 1024,0x90
scan last,rsi,rdi,edi,rdx,0x179
.section .note.GNU-stack,"",@progbits
