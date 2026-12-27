/* Repeat only at the positive-count entrance. The original scalar header
   at +29 stays available to callers which already have an arbitrary cursor.
   SysV requires DF clear on entry. */
.intel_syntax noprefix
.section .site_repeat_resource,"ax",@progbits
.Lstart:
    jle .Lempty
    movsxd r8, ebp
    mov rsi,[rdx+0x10]
    mov eax,ebp
    mov rdi,rsi
    repne scasd
    je .Lfound
    sub rdi,rsi
    mov rcx,rdi
    sub eax,eax
    jmp .Lmiss
    .org .Lstart+29,0x90
.Lnative:
    cmp dword ptr [rsi+rdi],ebp
    je .Lhit
    add rdi,4
    cmp rcx,rdi
    jne .Lnative
    jmp .Lmiss
.Lempty:
    xor eax,eax
    jmp .Lmiss
.Lfound:
    sub rdi,rsi
    lea rcx,[rdi+rcx*4]
    sub rdi,4
    sub eax,eax
    .org .Lstart+64,0x90
.Lhit:
    .set .Lmiss,.Lhit+(0xde1b3c-0xde1b03)
.section .note.GNU-stack,"",@progbits
