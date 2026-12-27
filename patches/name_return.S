/* Preserve the actual word and its addresses at every comparison.
 * The first PUSH and the original slow path still come from v32c.
 * The relative labels are tied to that product by the verifier.
 */
.intel_syntax noprefix
.text
.global consume,remaining,load_row,load_len,load_text,compare,again
.global vector_key,vector_text,reload_key,reload_text,unstack,released,missed
.macro retire
    test qword ptr [rsp],rax
#ifdef EXPLICIT
    lea rsp,[rsp+8]
#else
    add rsp,8
#endif
.endm
consume:
.Lconsume:
    retire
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
    lea rax,[rip+old_return]
#ifdef EXPLICIT
    mov [rsp-8],rax
    lea rsp,[rsp-8]
#else
    push rax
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
    retire
released:
.Lclamp:
    jmp old_clamp
missed:
.Lmiss:
    jmp original_miss
.section .note.GNU-stack,"",@progbits
