/* Local 27144646 parent. Use the original CALL unmodified on the
 * unguarded route. Decline the inline loop unless the resolved short
 * comparison and both operands have been identified. */
.intel_syntax noprefix
.section .site,"ax",@progbits
.global splice,clamp,low,selection
splice:
#ifndef AFTER
    cmp ebx,32
    jae entry
#endif
    xor r12d,r12d
    jmp .Lfirst
#ifdef AFTER
    nop
#endif
clamp:
.Lclamp:
    mov rax,-2147483648
    cmp r15,rax
    cmovl r15,rax
    not eax
    cmp r15,rax
    cmovge r15d,eax
    test r15d,r15d
    je .Lhit
selection:
#ifdef AFTER
.Lselect:
    cmp r12d,15
    je entry
    nop
#else
    .byte 0x0f,0x1f,0
#endif
low:
.Lnext:
    add r12,1
    cmp rbx,r12
    je .Lmiss
.Lfirst:
    mov r14,[r13+r12*8]
    mov rdx,[r14+0x28]
    mov r15,rdx
    sub r15,rbp
    cmova rdx,rbp
    test rdx,rdx
    je .Lclamp
    mov rdi,[r14+0x20]
    mov rsi,[rsp+0x60]
    call original_plt
    test eax,eax
#ifdef AFTER
    jne .Lselect
#else
    jne .Lnext
#endif
    jmp .Lclamp
    .byte 0x0f,0x1f,0x40,0
.Lhit:
.set .Lmiss,.Lhit+16

.section .route,"ax",@progbits
.global entry,first_row,first_len,first_text,gate,sig,slow,remaining
.global load_row,load_len,load_text,compare,again,vector_key,vector_text
.global reload_key,reload_text,unstack,released
.macro fetch slot,length,text
\slot:
    mov r14,[r13+r12*8]
\length:
    mov rdx,[r14+0x28]
    mov r15,rdx
    sub r15,rbp
    cmova rdx,rbp
    test rdx,rdx
    je clamp
\text:
    mov rdi,[r14+0x20]
.endm
entry:
#ifdef AFTER
    add r12,1
    cmp rbx,r12
    je miss
#else
    xor r12d,r12d
#endif
    fetch first_row,first_len,first_text
gate:
    cmp rbp,32
    ja .Lregular
    mov rsi,[rip+resolved]
    test rsi,rsi
    je .Lregular
    test sil,63
    jne .Lregular
sig:
    .include "guard.inc"
    test rdx,rdx
    jmp .Lcompare
slow:
.Lregular:
    test rdx,rdx
    jmp key_read
    .balign 32,0xcc
remaining:
.Lmore:
    add r12,1
    cmp rbx,r12
    je miss
    fetch load_row,load_len,load_text
compare:
.Lcompare:
    mov rsi,[rsp+0x60]
    lea rax,[rip+original_return]
    push rax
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
    je .Lrestore
    bsf eax,eax
reload_key:
    movzx ecx,byte ptr [rsi+rax]
reload_text:
    movzx eax,byte ptr [rdi+rax]
    sub eax,ecx
unstack:
.Lrestore:
    cmp qword ptr [rsp],0
    lea rsp,[rsp+8]
released:
    test eax,eax
    jne .Lmore
    jmp clamp
.section .note.GNU-stack,"",@progbits
