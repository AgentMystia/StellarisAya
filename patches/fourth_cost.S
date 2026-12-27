/* D2 only, reached after the original CMP RDI,2 and JB.
   The one-bit SHR leaves OF equal to the original sign bit. With OF=1
   the first IDIV is safe and the unmodified signed recurrence follows. */
.section .site_root_d,"ax",@progbits
    mov rsi,rdi
    shr rsi,1
    jno lookup_root_d

.text
.p2align 5
lookup_root_d:
    original_frame root_d
    mov rax,rdi
    shr rax,32
    jne .Lbig_d
.Lnarrow_d:
    mov eax,edi
    xor edx,edx
    div esi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jge root_d_hit
    mov rsi,rdx
    jmp .Lnarrow_d

.Lbig_d:
    movabs rax,-9990002500
    add rax,rdi
    cmp rax,120300000
    jb .Lfast_d
    jmp .Lwide_d
.Lnext_d:
    mov rsi,rdx
.Lwide_d:
    mov rax,rdi
    xor edx,edx
    div rsi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl .Lnext_d
    jmp root_d_hit

.Lfast_d:
    imul rsi,rdi,175483154
    shr rsi,45
    add esi,50125
    mov edx,esi
    imul edx,esi
    lea eax,[rdx+rsi]
    cmp edi,eax
    lea eax,[rsi+rsi+1]
    sbb eax,0
    cmp edi,edx
    sbb esi,0
    dec edx
    cmp edi,edx
    sbb eax,0
    mov edx,eax
    shr edx,1
    cmp rdx,rsi
    jmp root_d_hit
    .cfi_endproc
