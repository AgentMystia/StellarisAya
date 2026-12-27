/* Positive estimates use the same two top supports as split_roots.
   2..5 finish directly, 6 and 7 use a single in-place signed divide.
   All signed back edges stay in the original coordinate frame. */
.intel_syntax noprefix

.macro closer
    mov rsi,rcx
    bsr rcx,rdx
    inc ecx
    shr ecx,1
    mov eax,1
    shl eax,cl
    shr rdx,cl
    add rdx,rax
    shr rdx,1
    mov rcx,rsi
.endm

.macro finish site, back, cached=0
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl \back
.ifc \site,root_a
.if \cached
    mov ebx,0xb504f333
.endif
.else
    mov r10d,0xb504f333
.endif
    jmp \site\()_hit
.endm

#ifndef ROOT_HELPERS_ONLY
.macro small site, n, low, high
.section .site_\site,"ax",@progbits
.Lgate_\site:
    cmp \n,8
    jae lookup_\site
    lea eax,[\n+13]
.ifc \site,root_a
    shr eax,2
    mov edx,eax
    jmp .Lgate_\site-20
    nop
.else
    jmp .Ltiny_\site
    nop
.Lsigned_\site:
    mov rax,rcx
    cqo
    idiv rsi
    add rax,rsi
.Lsum_\site:
    /* ADD for signed, SHR EAX,2 for 2..7. Both MOVs preserve SF. */
    mov r10d,0xb504f333
    mov rdx,rax
    jns .Lhalf_\site
    inc rdx
.Lhalf_\site:
    sar rdx,1
    cmp rdx,rsi
.ifc \site,root_b
    jge .Lgate_\site+0x179
.else
    jge .Lgate_\site+0x54
.endif
    mov rsi,rdx
    or rdx,rcx
    shr rdx,32
    jmp .Lsigned_\site
.Ltiny_\site:
    shr eax,2
    jmp .Lsum_\site
    nop
    nop
.endif

.text
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx,\n
    shr rsi,31
    cmp esi,8
    jb .Llower_\site
    cmp esi,0x20000000
    jae .Lupper_\site
    closer
.Lwide_\site:
    mov rsi,rdx
    mov rax,\n
    cqo
    idiv rsi
    finish \site, .Lwide_\site
.Lupper_\site:
    cmp esi,1518500250
    jae .Lcap_\site
    lea edx,[rsi+1073741824]
    jmp .Lmiddle_\site
.Lcap_\site:
    mov eax,3037000500
    mul rdx
    add edx,1518500250
    jmp .Lmiddle_\site
.Llinear_\site:
    shr rdx,18
    add edx,65536
    jmp .Lmiddle_\site
.Llower_\site:
    test esi,esi
    je .Llow_\site
    cmp esi,2
    jne .Llinear_\site
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
.Lmiddle_\site:
    mov \high,esi
.Lcached_\site:
    mov rsi,rdx
    mov edx,\high
    mov eax,\low
    div esi
    finish \site, .Lcached_\site, 1
.Llow_\site:
    closer
.Lnarrow_\site:
    mov rsi,rdx
    mov eax,\low
    xor edx,edx
    div esi
    finish \site, .Lnarrow_\site
    .cfi_endproc
.endm

small root_a, rdi, edi, ebx
small root_b, rcx, ecx, r10d
small root_c, rcx, ecx, r10d
#endif
