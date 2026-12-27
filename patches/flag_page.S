/* A distinct 16-bit read at every cut. No scratch registers or stack
   changes. Enter after the original JNE with a successful predecessor. */
.intel_syntax noprefix
#define SPAN (2*WIDTH)
.text
.global flag_page
.type flag_page,@function
flag_page:
    sub rcx, rax
    lea rdx, [rdx+rax*2+SPAN-1]
.Lguard:
    test edx, 4096-SPAN
    jz .Lrecover
    sub rcx, WIDTH
    jb .Lshort
    .irp j,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \j < WIDTH
        cmp word ptr [rdx-SPAN+1+2*\j], bx
        je .Lfound\j
    .endif
    .endr
    add rax, WIDTH
    add rdx, SPAN
    jmp .Lguard
.Lrecover:
    sub rdx, rax
    sub rdx, rax
    sub rdx, SPAN-1
    add rcx, rax
    cmp rcx, rax
    jne flag_head
    jmp flag_miss
.Lshort:
    sub rdx, rax
    sub rdx, rax
    sub rdx, SPAN-1
    lea rcx, [rcx+rax+WIDTH]
    cmp rcx, rax
    je flag_miss
.Lscalar:
    cmp word ptr [rdx+rax*2], bx
    je flag_hit
    add rax, 1
    cmp rcx, rax
    jne .Lscalar
    jmp flag_miss
    .irp j,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
    .if \j < WIDTH
.Lfound\j:
        lea rcx, [rcx+rax+WIDTH]
        .if \j > 0
            add rax, \j
            add rdx, 2*\j
            jmp .Lfinish
        .endif
    .endif
    .endr
.Lfinish:
    sub rdx, rax
    sub rdx, rax
    sub rdx, SPAN-1
    cmp rax, rax
    jmp flag_hit
.size flag_page,.-flag_page
.section .note.GNU-stack,"",@progbits
