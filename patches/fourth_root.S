/* D only. Neither EBX nor ECX is scratch on this path.
   The initial SHR RDX,1 and the signed and unsigned loops stay in place. */
.section .site_root_d,"ax",@progbits
    jmp lookup_root_d
    nop

.text
.p2align 5
lookup_root_d:
    original_frame root_d
    /* Exact membership in [99950^2,100550^2), modulo 2^64. */
    movabs rax,-9990002500
    add rax,rdi
    cmp rax,120300000
    jae root_d_miss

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
