// A read-only table followed by an inaccessible guard page. Both live in
// this local test process. Every case must request an unreadable DWORD.
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using Word = std::uint64_t;
using Query = void (*)(Word,Word,Word,Word);
extern "C" {
void econ_category(Word,Word,Word,Word);
void econ_resource(Word,Word,Word,Word);
void cap_de(Word,Word,Word,Word);
volatile Word expected_rsp;
}

alignas(4096) static unsigned char table[3*4096] __attribute__((section(".test_table")));
static sigjmp_buf next;
static volatile sig_atomic_t active;
static volatile Word fields[22];

static void capture(int number,siginfo_t *info,void *frame) {
    const auto g=static_cast<ucontext_t *>(frame)->uc_mcontext.gregs;
    if (number!=SIGSEGV || !active || info->si_code!=SEGV_ACCERR ||
        info->si_addr!=table+8192 || g[REG_TRAPNO]!=14 ||
        static_cast<Word>(g[REG_RSP])!=expected_rsp || (g[REG_ERR]&2)) _exit(4);
    constexpr int keys[]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,REG_R8,
                          REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15,REG_RIP,
                          REG_EFL,REG_ERR,REG_TRAPNO,REG_CSGSFS};
    for (unsigned i=0;i<20;++i) fields[i]=static_cast<Word>(g[keys[i]]);
    fields[20]=reinterpret_cast<Word>(info->si_addr);
    fields[21]=info->si_code;
    active=0;
    siglongjmp(next,1);
}

static void exercise(Query test,Word count,Word tail,Word cursor,Word flags) {
    if (!sigsetjmp(next,1)) {
        active=1;
        Word base=reinterpret_cast<Word>(table+8192)-4*count-tail-cursor;
        test(base,cursor,cursor+4*(count+17),flags);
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
    constexpr Query tests[]={econ_category,econ_resource,cap_de};
    constexpr Word cursors[]={0,Word{1}<<32,~Word{3}};
    constexpr Word statuses[]={0x202,0xad7};
    for (auto test:tests) {
        for (Word count=0;count<=1025;++count) {
            if (count>=68 && count!=108 && count!=210 && count!=337 && count!=1025) continue;
            for (Word tail=0;tail<4;++tail)
                for (Word cursor:cursors)
                    for (Word flags:statuses)
                        exercise(test,count,tail,cursor,flags);
        }
    }
    return std::fflush(stdout)!=0;
}
