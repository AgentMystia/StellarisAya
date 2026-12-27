/* Ship relation index, 27144646. Reassemble at the original 54-byte
 * address. Only a register value and the arithmetic status are touched. */
.intel_syntax noprefix
.section .ship_index,"ax",@progbits
.set prime,0x1000193
.set squared,(prime*prime)&0xffffffff
.Lbegin:
    mov eax,0x811c9dc5
#ifdef EXCHANGE
    xor al,dl
    imul eax,eax,prime
    xor al,dh
    xchg eax,ebp
    imul ecx,ebp,prime
#else
    mov ecx,prime
    xor al,dl
    imul eax,ecx
    xor al,dh
    mov ebp,eax
    imul ecx,ebp
#endif
    imul eax,ebp,squared
    mov ebx,edx
    shr ebx,16
    jz .Lcommon
    xor cl,bl
    imul eax,ecx,prime
    shr ebx,8
.Lcommon:
    xor eax,ebx
    imul eax,eax,prime
.section .note.GNU-stack,"",@progbits
