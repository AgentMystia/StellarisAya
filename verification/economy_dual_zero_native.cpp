// Recover the complete integer context at the first static-amount load,
// or at a test UD2 inserted precisely on the old negative continuation.
#include <array>
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using Word=std::uint64_t;
using Query=void (*)(Word,Word,Word);
extern "C" {
    void amount_category(Word,Word,Word);
    void amount_resource(Word,Word,Word);
    void empty_category(Word,Word,Word);
    void empty_resource(Word,Word,Word);
    volatile Word parent_rsp;
}

alignas(4096) static unsigned char table[4096] __attribute__((section(".test_amount")));
static sigjmp_buf resume;
static volatile sig_atomic_t armed;
static volatile Word fields[21], stop;

static void capture(int number,siginfo_t *info,void *context) {
    auto *regs=static_cast<ucontext_t *>(context)->uc_mcontext.gregs;
    if (!armed || static_cast<Word>(regs[REG_RIP])!=stop || static_cast<Word>(regs[REG_RSP])!=parent_rsp)
        _exit(3);
    if (number==SIGSEGV) {
        if (info->si_code!=SEGV_ACCERR || info->si_addr!=table+0x5e0 ||
            regs[REG_TRAPNO]!=14 || (regs[REG_ERR]&2)) _exit(4);
    } else if (number!=SIGILL || regs[REG_TRAPNO]!=6 ||
               reinterpret_cast<Word>(info->si_addr)!=stop) _exit(5);
    constexpr int keys[]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,
                          REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15,
                          REG_RIP,REG_EFL,REG_TRAPNO,REG_ERR};
    for (unsigned j=0; j<19; ++j) fields[j]=regs[keys[j]];
    fields[19]=reinterpret_cast<Word>(info->si_addr);
    fields[20]=info->si_code;
    armed=0;
    siglongjmp(resume,1);
}

static void examine(Query fn,Word amount,Word initial,Word flags,Word pc) {
    if (!sigsetjmp(resume,1)) {
        stop=pc;
        armed=1;
        fn(amount,initial,flags);
        _exit(6);
    }
    if (armed) _exit(7);
    std::array<Word,21> out{};
    for (unsigned i=0;i<21;++i) out[i]=fields[i];
    if (std::fwrite(&out,sizeof(out),1,stdout)!=1) _exit(8);
}

int main() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) || sigaction(SIGILL,&sa,nullptr)
        || mprotect(table,4096,PROT_NONE)) return 2;
    constexpr Word sign=Word{1}<<63;
    constexpr Word values[]={sign,sign+1,Word{0}-100001,~Word{},0,1,99999,100000,100001,
                             100002,Word{1}<<32,(Word{1}<<32)+100000,sign-1};
    constexpr Word limits[]={0,1,Word{1}<<32,~Word{}};
    constexpr Word flags[]={0x202,0xad7};
    constexpr Word empty[]={0,0xffffffff,0x80000000};
    for (auto bits:flags) {
        for (auto value:values) {
            for (auto limit:limits) {
                examine(amount_category,value,limit,bits,value>=sign ? 0xde0dc4 : 0xde0af6);
                examine(amount_resource,value,limit,bits,value>=sign ? 0xde1e10 : 0xde1b43);
            }
            for (auto count:empty) {
                examine(empty_category,value,count,bits,0xde0aa9);
                examine(empty_resource,value,count,bits,0xde1af9);
            }
        }
    }
    return std::fflush(stdout)!=0;
}
