// Linked only to the test executable. Use the existing table and recorder.
extern "C" void flag_query(Word,Word,Word,Word);
static volatile sig_atomic_t steps, start_seen;
static volatile Word offset_in_page, extent;
static constexpr Word head=0x2d7f2f0;
static unsigned char *const start=table+4096;

static void capture(int number,siginfo_t *info,void *frame) {
    auto g=static_cast<ucontext_t *>(frame)->uc_mcontext.gregs;
    if (!active || static_cast<Word>(g[REG_RSP])!=expected_rsp) _exit(14);
    Word pc=static_cast<Word>(g[REG_RIP]);
    if (number==SIGTRAP) {
        if (info->si_code!=TRAP_TRACE || steps>=30) _exit(15);
        steps=steps+1;
        if (pc==head) {
            if (start_seen || g[REG_RAX]!=0 || static_cast<Word>(g[REG_RCX])!=extent ||
                g[REG_RBX]!=0x9867 || static_cast<Word>(g[REG_RDX])!=reinterpret_cast<Word>(start+offset_in_page))
                _exit(16);
            start_seen=1;
        } else if (start_seen) {
            if (start_seen!=1 || pc!=head+4 || (g[REG_EFL]&0x40)) _exit(17);
            start_seen=2;
            g[REG_EFL]&=~0x100;  // Stop single-stepping on the completed first read.
            if (offset_in_page<=4092 && mprotect(start,4096,PROT_NONE)) _exit(18);
        }
        return;
    }
    auto fault=start+(offset_in_page<=4092 ? offset_in_page+2 : 4096);
    if (number!=SIGSEGV || start_seen!=2 || info->si_code!=SEGV_ACCERR ||
        info->si_addr!=fault || g[REG_TRAPNO]!=14 || (g[REG_ERR]&2)) _exit(19);
    constexpr int keys[]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,REG_R8,
                          REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15,REG_RIP,
                          REG_EFL,REG_ERR,REG_TRAPNO,REG_CSGSFS};
    for (unsigned i=0;i<20;++i) fields[i]=static_cast<Word>(g[keys[i]]);
    fields[20]=reinterpret_cast<Word>(info->si_addr);
    fields[21]=info->si_code;
    active=0;
    siglongjmp(next,1);
}

static void exercise(Word n,Word offset) {
    if (mprotect(start,4096,PROT_READ)) _exit(20);
    if (!sigsetjmp(next,1)) {
        steps=0;
        start_seen=0;
        extent=n;
        offset_in_page=offset;
        active=1;
        flag_query(reinterpret_cast<Word>(start+offset),0,n,0x302);
        _exit(21);
    }
    if (active || start_seen!=2) _exit(22);
    Word record[22];
    for (unsigned i=0;i<22;++i) record[i]=fields[i];
    if (std::fwrite(record,sizeof record,1,stdout)!=1) _exit(23);
}

int main() {
    struct sigaction action{};
    action.sa_flags=SA_SIGINFO;
    action.sa_sigaction=capture;
    sigemptyset(&action.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&action,nullptr) ||
        sigaction(SIGTRAP,&action,nullptr) || mprotect(start+4096,4096,PROT_NONE)) return 1;
    constexpr Word offsets[]={4094,4093,0,1,3680,4078,4079,4092};
    constexpr Word more[]={1024,2047,2048,65535,0x7fffffff};
    for (Word n=2;n<=513;++n) for (Word off:offsets) exercise(n,off);
    for (Word n:more) for (Word off:offsets) exercise(n,off);
    return std::fflush(stdout)!=0;
}
