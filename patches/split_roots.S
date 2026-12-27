/* Preserve all original first-fault addresses. Between the guard and
   TEST the only non-register instructions are direct branches. */
.intel_syntax noprefix

.macro finish_split site, repeat, saved=0
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl \repeat
.ifc \site,root_a
.if \saved
    mov ebx,0xb504f333
.endif
.else
    mov r10d,0xb504f333
.endif
    jmp \site\()_hit
.endm

.macro split_root site, n, low, high
.section .site_\site,"ax",@progbits
.ifc \site,root_a
    /* The unchanged prefix shifted RSI once. OF is the sign of n. */
    jno .Lpositive_\site
    mov rax,rdi
    cqo
    idiv rsi
    add rax,rsi
    mov rdx,rax
    jns .Lhalf_\site
    inc rdx
.Lhalf_\site:
    sar rdx,1
    cmp rdx,rsi
    jl .Lretry_\site
    jmp .Ldone_\site
.Lpositive_\site:
    cmp rdi,8
    jae lookup_\site
    /* 2..7, r=(n>>2)+1, terminal sum=(3*n+24)>>3. */
    lea eax,[rdi+rdi*2+24]
    shr esi,1
    inc esi
    shr eax,3
    mov edx,eax
    shr edx,1
    cmp edx,esi
.Ldone_\site:
.else
    cmp rcx,8
    jae lookup_\site
    lea esi,[rcx+4]
    shr esi,2
.endif

.text
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx,\n
    shr rsi,31
    jnz .Llarge_\site
    /* H=0. Pick the closer of two consecutive power tangents. */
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
.Lnarrow_\site:
    mov rsi,rdx
    mov eax,\low
    xor edx,edx
    div esi
    finish_split \site, .Lnarrow_\site

.Llarge_\site:
    cmp esi,2
    je .Ltangent_\site
    cmp esi,8
    jb .Llinear_\site
    cmp esi,0x20000000
    jae .Lupper_\site
    /* 2^35 <= n < 2^61. The old signed form takes positive
       operands throughout, hence this IDIV never faults. */
    mov rsi,rcx
    bsr rax,rdx
    shr eax,1
    lea ecx,[rax+2]
    shr rdx,cl
    bts edx,eax
    mov rcx,rsi
.Lwide_\site:
    mov rsi,rdx
    mov rax,\n
    cqo
    idiv rsi
    finish_split \site, .Lwide_\site

.Llinear_\site:
    shr rdx,18
    add edx,65536
    jmp .Lmiddle_\site
.Ltangent_\site:
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
    jmp .Lmiddle_\site
.Lupper_\site:
    cmp esi,1518500250
    jae .Lcap_\site
    lea edx,[rsi+1073741824]
    jmp .Lmiddle_\site
.Lcap_\site:
    /* p = ceil(sqrt(2^63)), ceil(2^63/p) = p. */
    mov eax,3037000500
    mul rdx
    add edx,1518500250
.Lmiddle_\site:
    mov \high,esi
.Lcached_\site:
    mov rsi,rdx
    mov edx,\high
    mov eax,\low
    div esi
    finish_split \site, .Lcached_\site, 1
.ifc \site,root_a
.Lretry_\site:
    mov rsi,rdx
    or rdx,rdi
    shr rdx,32
    jmp root_a_hit-(0x1c2c74c-0x1c2c710)
.endif
    .cfi_endproc
.endm

split_root root_a, rdi, edi, ebx
split_root root_b, rcx, ecx, r10d
split_root root_c, rcx, ecx, r10d
