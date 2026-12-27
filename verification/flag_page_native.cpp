// Compiled with the same signal recorder as the 32-bit scan fixture.
extern "C" void flag_query(Word,Word,Word,Word);

static void exercise(Word count, Word tail, Word cursor, Word flags) {
    if (!sigsetjmp(next,1)) {
        active=1;
        const Word base=reinterpret_cast<Word>(table+8192)-2*(count+cursor)-tail;
        flag_query(base,cursor,cursor+count+17,flags);
        _exit(5);
    }
    if (active) _exit(6);
    Word record[22];
    for (unsigned i=0;i<22;++i) record[i]=fields[i];
    if (std::fwrite(record,sizeof record,1,stdout)!=1) _exit(7);
}

int main() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) ||
        mprotect(table,8192,PROT_READ) || mprotect(table+8192,4096,PROT_NONE)) return 1;
    constexpr Word cursors[]={0,Word{1}<<32,Word{1}<<63,~Word{3}};
    constexpr Word statuses[]={0x202,0xad7};
    for (Word count=0;count<=4095;++count) {
        if (count>69 && count!=128 && count!=337 && count!=1025 &&
            count!=2047 && count!=2048 && count!=2049 && count!=4095) continue;
        for (Word tail=0;tail<2;++tail)
            for (Word cursor:cursors)
                for (Word flags:statuses)
                    exercise(count,tail,cursor,flags);
    }
    return std::fflush(stdout)!=0;
}
