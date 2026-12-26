/* Test functions only. The linker places the calls and cleanup at the
   original PC offsets. The fixture receives the game's unwind metadata,
   never its instructions. All offsets into Trial are checked in C++. */
.text
#ifdef BRIDGE

/* Give the six callee-saved registers distinct values for the backtrace.
   The assembler generates this caller's CFI independently of the data
   under test. */
.macro remember reg, depth
    push %\reg
    .cfi_adjust_cfa_offset 8
    .cfi_offset \reg, -\depth
    mov $\depth, %\reg
.endm
.macro restore reg
    pop %\reg
    .cfi_adjust_cfa_offset -8
    .cfi_restore \reg
.endm
.globl bridge, after_probe
.type bridge,@function
bridge:
    .cfi_startproc
    remember rbx, 16
    remember rbp, 24
    remember r12, 32
    remember r13, 40
    remember r14, 48
    remember r15, 56
    sub $8,%rsp
    .cfi_adjust_cfa_offset 8
    call *%rsi
after_probe:
    add $8,%rsp
    .cfi_adjust_cfa_offset -8
    restore r15
    restore r14
    restore r13
    restore r12
    restore rbp
    restore rbx
    ret
    .cfi_endproc
.size bridge,.-bridge
#else

.section .personality,"aw",@progbits
.quad __gxx_personality_v0

.macro enter_small
    push %r15
    push %r14
    push %r12
    push %rbx
    sub $8,%rsp
    xor %r15d,%r15d
    xor %r14d,%r14d
    xor %r12d,%r12d
    mov %rdi,%rbx
.endm
.macro leave_small
    add $8,%rsp
    pop %rbx
    pop %r12
    pop %r14
    pop %r15
    ret
.endm

.section .trial_wrapper,"ax",@progbits
.globl trial_wrapper
trial_wrapper:
    enter_small
    mov (%rdi),%r15
    mov %r15,(%rsp)
    cmpb $0,49(%rdi)
    jne .Levaluate
    .org 0x1248f8b - 0x1248f30, 0x90
    call *16(%rdi)
    test %al,%al
    je 1f
.Levaluate:
    mov %rbx,%rdi
    .org 0x1248f9e - 0x1248f30, 0x90
    call *24(%rdi)
1:  leave_small
    /* Actual LSDA selects this cleanup. Record the slot and resume the
       same exception. The last call's return PC is at the end of the FDE. */
    .org 0x1248fe0 - 0x1248f30, 0x90
    mov %rax,%r12
    mov %rbx,%rdi
    mov (%rsp),%rsi
    call *32(%rbx)
    mov %r12,%rdi
    call *40(%rbx)

.section .trial_and,"ax",@progbits
.globl trial_and
trial_and:
    push %rbp
    push %r15
    push %r14
    push %r13
    push %r12
    push %rbx
    sub $24,%rsp
    xor %ebp,%ebp
    xor %r15d,%r15d
    xor %r14d,%r14d
    xor %r13d,%r13d
    xor %r12d,%r12d
    xor %ebx,%ebx
    .org 0x124ae90 - 0x124ae10, 0x90
    call *8(%rdi)
    add $24,%rsp
    pop %rbx
    pop %r12
    pop %r13
    pop %r14
    pop %r15
    pop %rbp
    ret

.section .trial_or,"ax",@progbits
.globl trial_or
trial_or:
    enter_small
    cmpb $0,48(%rdi)
    jne 2f
    .org 0x2d753e4 - 0x2d753c0, 0x90
    call *8(%rdi)
    jmp 3f
    .org 0x2d75417 - 0x2d753c0, 0x90
2:  call *8(%rdi)
3:  leave_small
#endif
.section .note.GNU-stack,"",@progbits
