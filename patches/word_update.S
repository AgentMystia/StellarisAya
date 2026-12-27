/* Linux 27144646, the full-word loop inside the state update function.
   No input/output access is moved, widened, combined or repeated. */
.intel_syntax noprefix
.section .site_word_update,"ax",@progbits
.Lop:
    /* The original MOV EAX,[RDX] at .Lop-2 is outside this interval. */
    .set .Lword,.Lop-2
    imul ebx,eax,0xcc9e2d51
#if defined(STEP_MATCH)
    /* Exactly the old 6, 3, 2 byte boundaries and fall-through sequence. */
    .nops 6
    rol ebx,15
# if defined(REMAKE_FLAGS)
    test ebx,ebx
# else
    .nops 2
# endif
#elif defined(KEEP_MULTIPLIES)
    imul eax,eax,0x16a88000
    shr ebx,17
    or ebx,eax
#else
    rol ebx,15
#endif
    imul eax,ebx,0x1b873593
    xor eax,r11d
    rol eax,13
#ifndef COMBINE_ADD
    lea r11d,[rax+rax*4]
    add r11d,0xe6546b64
#else
    lea r11d,[rax+rax*4-0x19ab949c]
#endif
    add rdx,4
    cmp rdx,r10
    jb .Lword
    /* The padding is reached once on exit. Even the next input fault
       sees the original load PC, GPRs and comparison flags. */
    .nops 0x31-(.-.Lop)
