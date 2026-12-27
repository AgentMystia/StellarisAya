/* Private 27144646 copy-parent experiment. Only the two unit-multiplier
   calls use these leaves. General insertions continue in the real code. */
.intel_syntax noprefix
.text
.macro save6
  push rbp
  push r15
  push r14
  push r13
  push r12
  push rbx
.endm
.macro leave6 reload, offset
  .if PRIVATE
    mov \reload, QWORD PTR [rsp+\offset]
    lea rsp, [rsp+48]
  .else
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
  .endif
  ret
.endm
.global key
key:
  save6
  push rax
  movsxd r15, DWORD PTR [rdi+20]
  cmp r15d, DWORD PTR [rdi+16]
  je .Lkgrow
  mov rcx, [rdi+8]
  mov eax, [rdx]
  mov [rcx+r15*4], eax
  lea eax, [r15+1]
  mov [rdi+20], eax
  movsxd r8, esi
  cmp esi, r15d
  jne .Lkshift
  lea rcx, [rcx+r15*4]
  mov rax, rcx
  add rsp, 8
  leave6 r15, 32
.Lkgrow:
  mov r14, rdx
  mov ebp, esi
  mov r13, rdi
  jmp key_grow
.Lkshift:
  mov rbx, rcx
  mov r14, rdx
  mov ebp, esi
  mov r13, rdi
  jmp key_position
.size key, .-key

.org 128, 0xcc
.global record
record:
  .if PRIVATE
    lea rsp, [rsp-48]
  .else
    save6
  .endif
  sub rsp, 40
  movsxd rbp, DWORD PTR [rdi+20]
  cmp ebp, DWORD PTR [rdi+16]
  je .Lrgrow
  mov rax, [rdi+8]
  shl rbp, 4
  movups xmm0, [rdx]
  movups [rax+rbp], xmm0
  /* A publisher may have changed BOTH length and base. Keep all three reads. */
  movsxd r8, DWORD PTR [rdi+20]
  add r8, 1
  mov [rdi+20], r8d
  mov rdx, [rdi+8]
  lea ebp, [r8-1]
  cmp ebp, esi
  jne .Lrshift
  mov r9, r8
  shl r9, 4
  mov rax, [rdi+8]
  lea rdi, [r9-16]
  add rax, rdi
  add rsp, 40
  leave6 rbp, 40
.Lrgrow:
  mov r12, rdx
  mov ebx, esi
  mov r15, rdi
  jmp record_grow
.Lrshift:
  /* At this exact call the source was (caller RSP + 16).
     Return word + six saves + 40 private bytes put it 112 bytes above us. */
  lea r12, [rsp+112]
  mov ebx, esi
  mov r15, rdi
  jmp record_position
.size record, .-record
.section .note.GNU-stack, "", @progbits
