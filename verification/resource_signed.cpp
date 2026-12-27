static void once(Word items,Word readable,Word tail,Word flags) {
    if (!sigsetjmp(next,1)) {
        active=1;
        Word base=reinterpret_cast<Word>(table+8192)-4*readable-tail;
        econ_resource(base,0,4*items,flags);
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
    constexpr Word add[]={1,2,8,16,17,31,32,64,1<<20,0};
    constexpr Word status[]={0x202,0xad7};
    for (Word readable=0;readable<=2047;++readable) {
        if (readable>128 && (readable<1023 || readable>1027) && readable!=2047) continue;
        for (Word tail=0;tail<4;++tail)
            for (Word remaining:add)
                for (Word flags:status)
                    once(remaining ? readable+remaining : 0x7fffffff,readable,tail,flags);
    }
    return std::fflush(stdout)!=0;
}
