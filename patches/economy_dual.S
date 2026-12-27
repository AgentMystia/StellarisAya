/* Keep the stock load, its branch and cursor ADD. The forward path
   leaves the old comparison with positive rows and a zero byte cursor. */
.intel_syntax noprefix
#include "frames.inc"

.macro dual name, cur, low, cur32, missdisp
    .section .tail_\name,"ax",@progbits
.Ltail_\name:
    .set .Lread_\name, .Ltail_\name-9
    .set .Lmiss_\name, .Lread_\name+\missdisp
    cmp cl,\low
    jg .Lread_\name
    cmp rcx,\cur
    je .Lmiss_\name
    stc
.globl relay_\name
relay_\name:
    jmp dual_\name
    .org .Ltail_\name+16,0x90

    .section .body_\name,"ax",@progbits
.globl dual_\name
dual_\name:
    original_frame \name
    /* A nonpositive row count enters the relay with CF=0 from TEST.
       Recreate the original prefix and enter its unchanged memory CMP. */
    jnc .Lempty_\name
    test rax,rax
    jnz .Lold_\name
    /* q points just after a successful DWORD. The largest permitted
       byte count on its last page is (-base-q) & 4092, even for q
       close to zero or an unaligned base. Use each length only once. */
    sub rcx,\cur
    lea eax,[rsi+\cur-1]
    not eax
    and eax,4092
    cmp rcx,rax
    cmovb rax,rcx
    and eax,-4
    sub rcx,rax
    /* Transfer a full group from RAX to RCX. On every hit their
       sum still counts all bytes following the first lane's start. */
    add rcx,4*WIDTH
    sub eax,4*WIDTH
    jb .Lendgroup_\name
    .p2align 5
.Lgroup_\name:
    .irp j,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \j < WIDTH
        cmp dword ptr [rsi+\cur+4*\j],ebp
        je .Lfound_\name\()_\j
    .endif
    .endr
    add \cur,4*WIDTH
    sub eax,4*WIDTH
    jae .Lgroup_\name
.Lendgroup_\name:
    sub rcx,4*WIDTH
    add eax,4*WIDTH
    jz .Ldone_\name
    cmp eax,16
    jb .Lsingle_\name
.Lfour_\name:
    .irp j,0,1,2,3
        cmp dword ptr [rsi+\cur+4*\j],ebp
        je .Lfound_\name\()_\j
    .endr
    add \cur,16
    sub eax,16
    je .Ldone_\name
    cmp eax,16
    jae .Lfour_\name
.Lsingle_\name:
    cmp dword ptr [rsi+\cur],ebp
    je .Lfound_\name\()_0
    add \cur,4
    sub eax,4
    jne .Lsingle_\name
.Ldone_\name:
    add rcx,\cur
    cmp rcx,\cur
    jne \name\()_read
    jmp \name\()_miss
    .irp j,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \j < WIDTH
.Lfound_\name\()_\j:
        add rcx,\cur
        .if \j
            add \cur,4*\j
        .endif
        .if \j != WIDTH-1
            jmp .Lfinish_\name
        .endif
    .endif
    .endr
.Lfinish_\name:
    add rcx,rax
    sub eax,eax
    jmp \name\()_hit
.Lold_\name:
    /* A standalone entry may have a live RAX. Leave it untouched and
       finish all complete words of this page before re-entering READ. */
    sub rcx,\cur
    lea \cur,[rsi+\cur+3]
    test \cur32,4092
    jz .Lrecover_\name
.Llegacy_\name:
    cmp dword ptr [\cur-3],ebp
    je .Llegacyhit_\name
    add \cur,4
    sub rcx,4
    je .Lrecover_\name
    test \cur32,4092
    jne .Llegacy_\name
.Lrecover_\name:
    sub \cur,rsi
    sub \cur,3
    add rcx,\cur
    cmp rcx,\cur
    jne \name\()_read
    jmp \name\()_miss
.Llegacyhit_\name:
    sub \cur,rsi
    sub \cur,3
    add rcx,\cur
    cmp \cur,\cur
    jmp \name\()_hit
.Lempty_\name:
    xor eax,eax
    lea rcx,[rip+zero_amount]
    jmp \name\()_empty
    .cfi_endproc
.endm

dual econ_category, rdx, dl, edx, 0x5f
dual econ_resource, rdi, dil, edi, 0x5c
.section .note.GNU-stack,"",@progbits
