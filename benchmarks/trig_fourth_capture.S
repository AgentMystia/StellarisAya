/* A non-PIE, test-only caller with a private deterministic stack. Preserve the
   original return word by saving RFLAGS only after returning to the host stack. */
.file "trig_fourth_capture.S"
.bss
.balign 64
.globl native_stack
native_stack:
    .skip 4096
.globl native_state
native_state:
    .skip 400
host_stack:
    .skip 8
prior_angle:
    .skip 8
prior_rdx:
    .skip 8

.text
.globl motion_checked
.type motion_checked,@function
motion_checked:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp,host_stack(%rip)
    lea native_stack+4096(%rip),%rsp
    mov $0x21,%eax
    mov $0x22,%ebx
    mov $0x26,%ebp
    mov $0x29,%r9d
    mov $0x30,%r10d
    mov $0x31,%r11d
    mov $0x32,%r12d
    mov $0x33,%r13d
    mov $0x34,%r14d
    mov $0x35,%r15d
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        pxor %xmm\n,%xmm\n
    .endr
    pushq $0x202
    popfq
    call motion_parent
.globl after_parent
after_parent:
    mov %rsp,native_state+56(%rip)
    mov host_stack(%rip),%rsp
    pushfq
    popq native_state+128(%rip)
    mov %rax,native_state(%rip)
    mov %rbx,native_state+8(%rip)
    mov %rcx,native_state+16(%rip)
    mov %rdx,native_state+24(%rip)
    mov %rdi,native_state+32(%rip)
    mov %rsi,native_state+40(%rip)
    mov %rbp,native_state+48(%rip)
    mov %r8,native_state+64(%rip)
    mov %r9,native_state+72(%rip)
    mov %r10,native_state+80(%rip)
    mov %r11,native_state+88(%rip)
    mov %r12,native_state+96(%rip)
    mov %r13,native_state+104(%rip)
    mov %r14,native_state+112(%rip)
    mov %r15,native_state+120(%rip)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu %xmm\n,native_state+136+16*\n(%rip)
    .endr
    stmxcsr native_state+392(%rip)
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
.size motion_checked,.-motion_checked

/* Optional input providers in the separate two-read control. The original
   QWORD loads at 0x3492325 and 0x3492465 execute with the same pointer.
   The provider guard precedes SUB, which defines all arithmetic flags. */
.macro provide name,number,load,rest
.globl \name\()_before
\name\()_before:
    mov %rdx,prior_rdx(%rip)
    mov (%rdi),%rdx
    mov %rdx,prior_angle(%rip)
    mov provider_offset(%rip),%rdx
    cmp $32,%rdx
    jae .Linvalid
    mov supplied(%rdx),%rdx
    mov %rdx,(%rdi)
    mov prior_rdx(%rip),%rdx
    push %rbx
    sub $16,%rsp
    jmp \load
.globl \name\()_after
\name\()_after:
    mov prior_angle(%rip),%rdx
    mov %rdx,(%rdi)
    mov provider_offset(%rip),%rdx
    movb $\number+1,delivered(%rdx)
    lea 8(%rdx),%rdx
    mov %rdx,provider_offset(%rip)
    movabs $0x1ab3a5cc6945fdd,%rdx
    jmp \rest
.endm
provide sine,0,0x3492325,0x3492332
provide cosine,1,0x3492465,0x3492479
.Linvalid:
    ud2
.section .note.GNU-stack,"",@progbits
