/* Same private caller stack, flags, GPRs and return address for both targets.
   The target and output pointers are scratch words above this call's RSP. */
.text
.global observe
.type observe,@function
observe:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    sub $24,%rsp
    mov %rsi,(%rsp)
    mov %rdx,8(%rsp)
    mov $0x21,%eax
    mov $0x22,%ebx
    mov $0x23,%ecx
    mov $0x24,%edx
    mov $0x25,%esi
    mov $0x26,%ebp
    mov $0x27,%r8d
    mov $0x28,%r9d
    mov $0x29,%r10d
    mov $0x30,%r11d
    mov $0x31,%r12d
    mov %rsp,%r13
    mov $0x33,%r14d
    mov $0x34,%r15d
    cmp %rbx,%rax
    call *(%rsp)
    pushfq
    push %r15
    mov 24(%rsp),%r15
    mov %rax,0(%r15)
    mov %rbx,8(%r15)
    mov %rcx,16(%r15)
    mov %rdx,24(%r15)
    mov %rdi,32(%r15)
    mov %rsi,40(%r15)
    mov %rbp,48(%r15)
    mov %r8,64(%r15)
    mov %r9,72(%r15)
    mov %r10,80(%r15)
    mov %r11,88(%r15)
    mov %r12,96(%r15)
    mov %r13,104(%r15)
    mov %r14,112(%r15)
    pop %rax
    mov %rax,120(%r15)
    pop %rax
    mov %rax,128(%r15)
    mov %rsp,56(%r15)
    add $24,%rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
.size observe,.-observe
.section .note.GNU-stack,"",@progbits
