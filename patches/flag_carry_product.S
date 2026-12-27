/* Z8 leaves the page through flag_head. Complete its same-page tail
   before re-entering the caller at the first possibly unreadable word. */
#define WIDTH 8
#include "flag_page.S"
.text
.org 320,0
.globl page_tail
.type page_tail,@function
page_tail:
.Lcurrent:
    lea rdx, [rdx+rax*2+1]
    test edx, 4094
    jz .Lfirst
    sub rdx, rax
    sub rdx, rax
    sub rdx, 1
    cmp word ptr [rdx+rax*2], bx
    je flag_hit
    add rax, 1
    cmp rcx, rax
    jne .Lcurrent
    jmp flag_miss
.Lfirst:
    sub rdx, rax
    sub rdx, rax
    sub rdx, 1
    cmp rcx, rax
    jmp original_head
.size page_tail,.-page_tail
