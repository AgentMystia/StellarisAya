/* Linux 27144646. Exactly the original profile read, all CALL sites
   and the flag producer survive. The two experiments are independent. */
.intel_syntax noprefix
#ifdef FOLD_PUSH
.section .site_wrapper_push,"ax",@progbits
    push 0
    lea rax,[rip+(0x551b2c0-0x1248f40)]
    mov r14,rsi
    mov rbx,rdi
    .nops 7
#endif
#ifdef SHORT_TAIL
.section .site_wrapper_exit,"ax",@progbits
.Lbegin:
    .set .Ldone,.Lbegin+0x1b
    .set .Lcleanup,.Lbegin+0xb
    je .Ldone
    jmp .Lcleanup
#endif
.section .note.GNU-stack,"",@progbits
