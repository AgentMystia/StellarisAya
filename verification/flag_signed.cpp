// Exercise only naturally initialized WORD cursors, including odd starts.
extern "C" void flag_query(Word,Word,Word,Word);

static void once(Word items, Word count, Word tail, Word flags) {
    if (!sigsetjmp(next,1)) {
        active=1;
        Word base=reinterpret_cast<Word>(table+8192)-2*count-tail;
        flag_query(base,0,items,flags);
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
    constexpr Word add[]={1,2,8,17,127,128,129,167,256,0};
    constexpr Word status[]={0x202,0xad7};
    for (Word n=0;n<=4095;++n) {
        if (n>260 && n!=296 && n!=297 && n!=337 && (n<2047 || n>2049) && n!=4095) continue;
        for (Word tail=0;tail<2;++tail)
            for (Word more:add)
                for (Word flags:status)
                    once(more ? n+more : 0x7fffffff,n,tail,flags);
    }
    return std::fflush(stdout)!=0;
}
