// Appended to the fixed 19-case fixture. The argument is the caller's
// stack offset *inside* lookup, before the unmodified 0x1076221 CALL.
extern "C" unsigned at_offset(unsigned offset, unsigned reps, void* outer);
asm(R"(
    .text
    .globl at_offset
    .type at_offset,@function
at_offset:
    .cfi_startproc
    push %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset 6,-16
    mov %rsp,%rbp
    .cfi_def_cfa_register %rbp
    push %rbx
    .cfi_offset 3,-24
    push %r12
    .cfi_offset 12,-32
    push %r13
    .cfi_offset 13,-40
    mov %rdx,%r13
    mov %esi,%r12d
    xor %ebx,%ebx
    add $160,%edi
    and $4095,%edi
    and $-4096,%rsp
    sub $4096,%rsp
    add %rdi,%rsp
.Lrun:
    mov %r13,%rdi
    xor %esi,%esi
    mov $13,%edx
    call lookup
    movzbl %al,%eax
    add %eax,%ebx
    sub $1,%r12d
    jnz .Lrun
    mov %ebx,%eax
    lea -24(%rbp),%rsp
    pop %r13
    .cfi_restore 13
    pop %r12
    .cfi_restore 12
    pop %rbx
    .cfi_restore 3
    pop %rbp
    .cfi_def_cfa %rsp,8
    .cfi_restore 6
    ret
    .cfi_endproc
    .size at_offset,.-at_offset
)");

int main(int argc,char **argv) {
    if (argc!=2) return 2;
    for (unsigned i=0;i<4;++i) names[i]=std::string(label_prefix)+suffix[i];
    bool check=std::string_view(argv[1])=="check";
    const unsigned round=check?0:std::strtoul(argv[1],nullptr,10);
    require(round<4);
    constexpr unsigned step[]={1,181,95,253};
    constexpr unsigned origin[]={0,173,121,41};
    constexpr unsigned cases[]={0,3,10};
    for (unsigned group=0;group<(check?tests:3);++group) {
        const unsigned id=check?group:cases[(round+group)%3];
        const auto expected=prepare(id);
        if (check) {
            made=destroyed=queries=0;
            const unsigned offset=(id*13%256)*16;
            require(at_offset(offset,1,owner.data())==expected.result);
            require(made==expected.visited && queries==made && destroyed==made && observed==offset);
            std::printf("%u %u %u\n",id,expected.result,expected.visited);
            continue;
        }
        const unsigned reps=id==10 ? 8192u : 128u;
        for (unsigned i=0;i<256;++i) {
            const unsigned offset=16*((origin[round]+i*step[round])%256);
            made=destroyed=queries=0;
            observed=4096;
            require(at_offset(offset,8,owner.data())==8*expected.result && observed==offset);
            const auto start=now();
            const unsigned result=at_offset(offset,reps,owner.data());
            const auto elapsed=now()-start;
            require(observed==offset && result==reps*expected.result);
            require(made==(reps+8)*expected.visited && queries==made && destroyed==made);
            std::printf("%u %u %u %u %u %lu\n",id,observed,reps,result,made,elapsed);
        }
    }
}
