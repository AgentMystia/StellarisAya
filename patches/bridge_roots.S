/* Only 8 <= n < 2^63 reaches a new block. Keep the original frame,
   signed divide, back edge and #DE address of the in-place L family. */
.intel_syntax noprefix
.macro bridge site, n, low, high
.section .site_\site,"ax",@progbits
.ifc \site,root_a
    test \n,-8
    jne lookup_\site
.else
    cmp \n,8
    jae lookup_\site
    lea esi,[\n+4]
    shr esi,2
.endif

.text
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx,\n
    /* Inline SHR already formed n >> 1 and ruled out signed inputs. */
    shr rsi,31
    mov \high,esi
    jnz .Llarge_\site
.Lpower_\site:
    /* floor(n / 2^(h+2)) < 2^h for h = floor(log2(n) / 2). */
    mov rsi,rcx
    bsr rax,rdx
    shr eax,1
    lea ecx,[rax+2]
    shr rdx,cl
    bts edx,eax
    mov rcx,rsi
.Lready_\site:
    mov esi,edx
    mov edx,\high
    mov eax,\low
    div esi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl .Lready_\site
    mov \high,0xb504f333
    jmp \site\()_hit
.Llarge_\site:
    cmp esi,2
    je .Ltangent_\site
    cmp esi,8
    jae .Lpower_\site
    shr rdx,18
    add edx,65536
    jmp .Lready_\site
.Ltangent_\site:
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
    jmp .Lready_\site
    .cfi_endproc
.endm
bridge root_a, rdi, edi, ebx
bridge root_b, rcx, ecx, r10d
bridge root_c, rcx, ecx, r10d
