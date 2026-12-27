/* Begins immediately after the unchanged slow exit. The first operand
 * always gets the old CALL return word. A zero result never takes the
 * next-row edge, even if both independent byte reloads changed. */
.intel_syntax noprefix
.text
.global prime,prime_saved,consume,remaining,load_row,load_len,load_text
.global compare,again,vector_key,vector_text,reload_key,reload_text,unstack,released,missed
prime:
    mov rsi,[rsp+0x60]
    lea rax,[rip+old_return]
    push rax
prime_saved:
    jmp .Lagain
    /* Origin is 22 bytes before the aligned beginning of this loop. */
    .org prime+22,0xcc
consume:
.Lconsume:
#ifndef PRIVATE_WORD
    test qword ptr [rsp],rax
#endif
    lea rsp,[rsp+8]
remaining:
    add r12,1
    cmp rbx,r12
    je .Lmiss
load_row:
    mov r14,[r13+r12*8]
load_len:
    mov rdx,[r14+0x28]
    mov r15,rdx
    sub r15,rbp
    cmova rdx,rbp
    test rdx,rdx
    je .Lclamp
load_text:
    mov rdi,[r14+0x20]
compare:
    mov rsi,[rsp+0x60]
#ifdef PRIVATE_WORD
    lea rsp,[rsp-8]
#else
    lea rax,[rip+old_return]
    push rax
#endif
again:
.Lagain:
    mov eax,-1
    bzhi eax,eax,edx
    kmovd k2,eax
vector_key:
    vmovdqu8 ymm18{k2}{z},[rsi]
vector_text:
    vpcmpnequb k1{k2},ymm18,[rdi]
    kmovd eax,k1
    test eax,eax
    je .Lunstack
    bsf eax,eax
reload_key:
    movzx ecx,byte ptr [rsi+rax]
reload_text:
    movzx eax,byte ptr [rdi+rax]
    sub eax,ecx
    jne .Lconsume
unstack:
.Lunstack:
#ifndef PRIVATE_WORD
    test qword ptr [rsp],rax
#endif
    lea rsp,[rsp+8]
released:
.Lclamp:
    jmp old_clamp
missed:
.Lmiss:
    jmp original_miss
.section .note.GNU-stack,"",@progbits
