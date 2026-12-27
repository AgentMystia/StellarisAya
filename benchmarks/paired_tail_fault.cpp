// Compare only locally linked copy routines with synthetic, guarded destinations.
// Run one invocation per input, catching the first data fault on a separate stack.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <csetjmp>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using U=std::uint32_t;
using W=std::uint64_t;
using Byte=unsigned char;
extern "C" {
    alignas(64) Byte test_stack[32768];
    alignas(64) Byte destination[0xb8],source[0xb8];
    extern Byte *definition_table;
    [[noreturn]] void enter();
}
// The two CALL return words, all general registers and stack contents have
// deterministic values even under process ASLR. Never return from this stack.
asm(R"(
.text
.p2align 4
.globl enter
.type enter,@function
enter:
  lea test_stack+32768(%rip),%rsp
  lea destination(%rip),%rdi
  lea source(%rip),%rsi
  mov $100000,%edx
  mov $0xffffffff,%ecx
  xor %r8d,%r8d
  mov $0x21,%eax
  mov $0x22,%ebx
  mov $0x24,%ebp
  mov $0x29,%r9d
  mov $0x30,%r10d
  mov $0x31,%r11d
  mov $0x32,%r12d
  mov $0x33,%r13d
  mov $0x34,%r14d
  mov $0x35,%r15d
  pxor %xmm0,%xmm0
  call copy_parent
  ud2
.size enter,.-enter
)");

alignas(4096) static Byte pages[8192];
alignas(64) static Byte alternate[128*1024];
alignas(64) static Byte records[64],keys[16],row[16],table[176];
static sigjmp_buf recovered;
constexpr int regs[]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RDI,REG_RSI,REG_RBP,REG_RSP,
                      REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15,
                      REG_RIP,REG_EFL,REG_ERR,REG_TRAPNO};
struct State {
    W word[std::size(regs)];
    W address;
    U code,mxcsr,xmm0[4];
};
static volatile State hit;

static void on_fault(int signal,siginfo_t *info,void *ptr) {
    if (signal!=SIGSEGV || info->si_code!=SEGV_ACCERR) _exit(6);
    const auto &ctx=static_cast<ucontext_t *>(ptr)->uc_mcontext;
    for (U j=0;j<std::size(regs);j++)
        hit.word[j]=W(ctx.gregs[regs[j]]) & (regs[j]==REG_EFL ? 0x8d5ULL : ~0ULL);
    hit.address=reinterpret_cast<W>(info->si_addr);
    hit.code=info->si_code;
    if (!ctx.fpregs) _exit(7);
    hit.mxcsr=ctx.fpregs->mxcsr;
    for (U j=0;j<4;j++) hit.xmm0[j]=ctx.fpregs->_xmm[0].element[j];
    siglongjmp(recovered,1);
}

template<typename T> static void put(Byte *where,T value) {
    std::memcpy(where,&value,sizeof(value));
}
static void dump(const Byte *p,U size) {
    std::putchar(' ');
    for (U j=0;j<size;j++) std::printf("%02x",p[j]);
}
static void check(bool ok) {
    if(!ok) std::abort();
}
static void test(U kind,U accessible) {
    std::memset(test_stack,0xdd,sizeof(test_stack));
    std::memset(destination,0,sizeof(destination));
    std::memset(source,0,sizeof(source));
    std::memset(records,0xc3,sizeof(records));
    std::memset(keys,0x5a,sizeof(keys));
    std::memset(pages+4096-32,0x71,32);
    std::memset(row,0,sizeof(row));
    put(row,W(0x1122334455667788));
    put(row+12,U(0xaa5511ee));
    put(table+156,U(0x80000000));
    Byte *const bad=pages+4096-accessible;
    // Source, flags, key destination, record destination respectively.
    definition_table=kind==1?bad-156:table;
    put(source+16,keys);
    put(source+0x38,kind==0?bad:row);
    put(source+0x1c,U(1));
    put(source+0x44,U(1));
    put(destination+16,kind==2?bad:keys);
    put(destination+0x38,kind==3?bad:records);
    put(destination+0x18,U(4));
    put(destination+0x40,U(4));
    if (!sigsetjmp(recovered,1)) enter();
    check(hit.address==reinterpret_cast<W>(pages+4096) && hit.code==SEGV_ACCERR);
    std::printf("%u %u %lu %u %u",kind,accessible,hit.address,hit.code,hit.mxcsr);
    for(U j=0;j<std::size(regs);j++) std::printf(" %lu",hit.word[j]);
    for(U j=0;j<4;j++) std::printf(" %u",hit.xmm0[j]);
    dump(destination,sizeof(destination));
    dump(keys,sizeof(keys));
    dump(records,sizeof(records));
    dump(pages+4096-32,32);
    dump(test_stack+sizeof(test_stack)-256,256);
    std::putchar('\n');
}

int main() {
    check(sysconf(_SC_PAGESIZE)==4096);
    check(mprotect(pages+4096,4096,PROT_NONE)==0);
    stack_t ss{};
    ss.ss_sp=alternate;
    ss.ss_size=sizeof(alternate);
    check(sigaltstack(&ss,nullptr)==0);
    struct sigaction action{};
    action.sa_sigaction=on_fault;
    action.sa_flags=SA_ONSTACK|SA_SIGINFO;
    check(sigemptyset(&action.sa_mask)==0 && sigaction(SIGSEGV,&action,nullptr)==0);
    for(U k=0;k<4;k++)
        for(U i=0;i<((k==1||k==2)?4u:16u);i++) test(k,i);
}
