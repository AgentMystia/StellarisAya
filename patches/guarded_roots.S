/* Preserve the signed IDIV PC. Only a nonpositive next divisor can
   fault. Use the same OR and SHR operand as stock on that back edge. */
#define ROOT_HELPERS_ONLY
#include "inline_small_roots.S"

.macro guarded site, n, low, high
.section .site_\site,"ax",@progbits
.Lgate_\site:
.ifc \site,root_a
    jno .Lpositive_\site
.else
    cmp rcx,8
    jae lookup_\site
    lea eax,[rcx+rcx*2+24]
    jmp .Ltiny_\site
.endif
.Lsigned_\site:
    mov rax,\n
    cqo
    idiv rsi
    add rax,rsi
.Lsum_\site:
.ifnc \site,root_a
    mov r10d,0xb504f333
.endif
    mov rdx,rax
    sar rdx,1
    jle .Lcold_\site
    cmp rdx,rsi
.ifc \site,root_a
    jge .Lgate_\site+0x3e
.else
.ifc \site,root_b
    jge .Lgate_\site+0x179
.else
    jge .Lgate_\site+0x54
.endif
.endif
    mov rsi,rdx
    jmp .Lsigned_\site
.ifc \site,root_a
.Lpositive_\site:
    cmp rdi,8
    jae lookup_\site
    lea eax,[rdi+rdi*2+24]
.endif
.Ltiny_\site:
    shr esi,1
    inc esi
    shr eax,3
.ifc \site,root_a
    mov edx,eax
    shr edx,1
    cmp edx,esi
.else
    jmp .Lsum_\site
    .fill 4,1,0x90
.endif

.text
.p2align 5
lookup_\site:
    original_frame \site
    mov rdx,\n
    shr rsi,31
    je .Llow_\site
    lea eax,[rsi-8]
    cmp eax,0x1ffffff8
    jae .Lother_\site
    closer
.Lwide_\site:
    mov rsi,rdx
    mov rax,\n
    cqo
    idiv rsi
    finish \site, .Lwide_\site
.Lother_\site:
    cmp esi,2
    je .Ltangent_\site
    cmp esi,8
    jb .Llinear_\site
    cmp esi,1518500250
    jae .Lcap_\site
    lea edx,[rsi+1073741824]
    jmp .Lwide_\site
.Lcap_\site:
    mov eax,3037000500
    mul rdx
    add edx,1518500250
    jmp .Lwide_\site
.Llinear_\site:
    shr rdx,18
    add edx,65536
    jmp .Lmiddle_\site
.Ltangent_\site:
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
    cmp edx,32
    jb .Lexact_\site
    closer
.Lnarrow_\site:
    mov rsi,rdx
    mov eax,\low
    xor edx,edx
    div esi
    finish \site, .Lnarrow_\site
.Lexact_\site:
    lea eax,[rdx-99]
    imul eax,edx
    mov edx,728
    sub edx,eax
    shr edx,9
    jmp .Lnarrow_\site
.Lcold_\site:
    /* For s=0 or 1, SAR gives the correct zero already. For s<0
       add back the low bit shifted into CF to round toward zero. */
    jz .Lrounded_\site
    adc rdx,0
.Lrounded_\site:
    cmp rdx,rsi
    jge \site\()_hit
    mov rsi,rdx
    or rdx,\n
    shr rdx,32
.ifc \site,root_a
    jmp root_a_hit-(0x1c2c74c-0x1c2c710)
.else
.ifc \site,root_b
    jmp root_b_hit-(0x1c2bce9-0x1c2bb80)
.else
    jmp root_c_hit-(0x1c2ccc4-0x1c2cc80)
.endif
.endif
    .cfi_endproc
.endm
guarded root_a, rdi, edi, ebx
guarded root_b, rcx, ecx, r10d
guarded root_c, rcx, ecx, r10d
