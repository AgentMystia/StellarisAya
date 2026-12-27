/* Offline parent with the same source reads and a single real CALL per
 * chain of unequal keys. Retain the original continuation on the stack. */
.intel_syntax noprefix
.text
.global name_chain
.global next_entry,load_row,load_len,load_text,load_key,again,vector_key,vector_text
.global reload_key,reload_text,done,empty,exhausted,other
name_chain:
    cmp rbp,32
    ja other
    jmp again

    .balign 16,0xcc
next_entry:
#ifdef PRESERVE
    /* The return word is part of the private, readable frame. */
    cmp qword ptr [rsp],0
#endif
#ifndef STAY
    lea rsp,[rsp+8]
#endif
    add r12,1
    cmp rbx,r12
    je exhausted
load_row:
    mov r14,[r13+r12*8]
load_len:
    mov rdx,[r14+0x28]
    mov r15,rdx
    sub r15,rbp
    cmova rdx,rbp
    test rdx,rdx
    je empty
load_text:
    mov rdi,[r14+0x20]
load_key:
#ifdef STAY
    mov rsi,[rsp+0x68]
#else
    mov rsi,[rsp+0x60]
#ifdef PRESERVE
    lea rax,[rip+old_return]
    push rax
#else
    lea rsp,[rsp-8]
#endif
#endif
again:
    mov eax,-1
    bzhi eax,eax,edx
    kmovd k2,eax
vector_key:
    vmovdqu8 ymm18{k2}{z},[rsi]
vector_text:
    vpcmpnequb k1{k2},ymm18,[rdi]
    kmovd eax,k1
    test eax,eax
    je done
    bsf eax,eax
reload_key:
    movzx ecx,byte ptr [rsi+rax]
reload_text:
    movzx eax,byte ptr [rdi+rax]
    sub eax,ecx
    jne next_entry
done:
    ret
empty:
    /* Return to the real length-difference test with R15 from this row. */
    xor eax,eax
#ifndef STAY
    lea rsp,[rsp-8]
#endif
    ret
exhausted:
    /* Parent repeats the index increment and complete bound comparison. */
    sub r12,1
#ifndef STAY
    lea rsp,[rsp-8]
#endif
    ret
other:
    jmp generic_comparison
.section .note.GNU-stack,"",@progbits
