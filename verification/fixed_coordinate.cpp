// Compare the actual return and the bytes around it, then isolate fault sites.
#include <bit>
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using W = std::uint64_t;
using S = std::int64_t;
constexpr W Page=4096;
constexpr S Scale=100000;
constexpr S Unit=32768;
constexpr S Limit=INT64_MAX/Scale;
constexpr W Factor=0x29f16b11c6d1e109ULL;
constexpr W Mask=0x8d5;
extern "C" {
void execute(unsigned char *dest,const unsigned char *source,W initial_flags);
volatile W expected_rsp;
volatile W after[8];
extern unsigned char returned;
}

alignas(Page) static unsigned char data[3*Page] __attribute__((section(".test_table")));
static sigjmp_buf next_case;
static volatile std::sig_atomic_t active;
static volatile W captured[22];
static W normal_count,overlap_count,fault_count,sum;
static constexpr W init_flags[]={0x202,0xad7,0x602,0xed7};
static constexpr S edges[]={INT64_MIN,INT64_MIN+1,-Limit*Scale,-100004,-100001,-100000,
    -99999,-3125,-4,-1,0,1,4,3125,99999,100000,100001,100004,Limit*Scale,INT64_MAX-1,INT64_MAX};

static W expected_flags(S a,S b) {
    W x=a,y=b,z=x+y;
    return W(z<x) | (W((std::popcount(z&255)&1)==0)<<2) | ((x^y^z)&16) |
        (W(z==0)<<6) | ((z>>63)<<7) | (((~(x^y)&(z^x))>>63)<<11);
}

static void run(S x,int offset=16,unsigned tail=0,W flags=0x202) {
    unsigned char *src=data+Page-tail;
    unsigned char *dst=src+offset;
    unsigned char expected[64];
    auto *area=src-24;
    std::memset(area,0x5b,sizeof expected);
    std::memcpy(src,&x,sizeof x);
    std::memcpy(expected,area,sizeof expected);
    S value=static_cast<S>((__int128(x)*Unit)/Scale);
    std::memcpy(expected+(dst-area),&value,sizeof value);
    execute(dst,src,flags);
    S b=(x/Scale)*Unit;
    W expected_status=expected_flags(value-b,b);
    if (std::memcmp(expected,area,sizeof expected) || after[0]!=reinterpret_cast<W>(dst) ||
        after[1]!=W(x) || after[2]!=W(value) || after[3]!=W(b) ||
        after[4]!=Factor || after[5]!=reinterpret_cast<W>(dst) ||
        (after[6]&(Mask|0x400))!=(expected_status|(flags&0x400)) ||
        after[7]!=expected_rsp+8) {
        std::fprintf(stderr,"bad result x=%lld offset=%d tail=%u\n",static_cast<long long>(x),offset,tail);
        std::exit(2);
    }
    sum=std::rotl(sum,7)+after[2]+after[6]%4096;
    ++normal_count;
    if (offset>-8 && offset<8) ++overlap_count;
}

static void capture(int number,siginfo_t *info,void *frame) {
    const auto g=static_cast<ucontext_t *>(frame)->uc_mcontext.gregs;
    if (number!=SIGSEGV || !active || info->si_code!=SEGV_ACCERR || info->si_addr!=data+Page ||
        g[REG_TRAPNO]!=14 || static_cast<W>(g[REG_RSP])!=expected_rsp ||
        *reinterpret_cast<const W *>(expected_rsp)!=reinterpret_cast<W>(&returned)) _exit(3);
    constexpr int regs[]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,
                          REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15,
                          REG_RIP,REG_EFL,REG_ERR,REG_TRAPNO,REG_CSGSFS};
    for (unsigned i=0;i<20;++i) captured[i]=static_cast<W>(g[regs[i]]);
    captured[20]=reinterpret_cast<W>(info->si_addr);
    captured[21]=info->si_code;
    active=0;
    siglongjmp(next_case,1);
}

static void failure(S x,W flags,unsigned mode,unsigned tail) {
    auto *edge=data+Page-tail;
    auto *good=data+128;
    auto *src=mode==2?good:edge;
    auto *dst=mode==0?good:edge;
    std::memset(good,0x11,8);
    std::memset(edge,0x22,8);
    std::memcpy(src,&x,8);
    unsigned char before[16];
    std::memcpy(before,good,8);
    std::memcpy(before+8,edge,8);
    // 0. Bad source. 1. Both bad. 2. Bad destination. 3. In-place read-only.
    if (mprotect(data+Page,Page,mode==3?PROT_READ:PROT_NONE)) std::exit(4);
    if (!sigsetjmp(next_case,1)) {
        active=1;
        execute(dst,src,flags);
        std::exit(5);
    }
    if (active || mprotect(data+Page,Page,PROT_READ|PROT_WRITE) ||
        std::memcmp(before,good,8) || std::memcmp(before+8,edge,8)) std::exit(6);
    W row[26]={W(x),flags,mode,tail};
    for(unsigned j=0;j<22;++j) row[4+j]=captured[j];
    if(std::fwrite(row,sizeof row,1,stdout)!=1) std::exit(7);
    ++fault_count;
}

int main() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=Page || sigaction(SIGSEGV,&sa,nullptr)) return 1;
#ifdef OBSERVE_ONE
    failure(OBSERVE_ONE,0x202,2,5);
    return 0;
#endif
    // All signed residues at q=0. Full next and last complete quotient
    // intervals, and the two partial intervals touching INT64_MIN/MAX.
    for (S r=1-Scale;r<Scale;++r) run(r);
    for (S r=0;r<Scale;++r) {
        for (S q:{S(1),Limit-1}) {
            run(q*Scale+r);
            run(-q*Scale-r);
        }
        if (r<=INT64_MAX%Scale) run(Limit*Scale+r);
        if (r<=-(INT64_MIN%Scale)) run(-Limit*Scale-r);
    }
    W u=0;
    for(unsigned i=0;i<(1U<<20);++i) {
        u+=0x9e3779b97f4a7c15ULL;
        run(std::bit_cast<S>(u));
    }
    for (S x:edges) for (W flags:init_flags) for (unsigned tail=0;tail<8;++tail) {
        for (int offset=-8;offset<=8;++offset) run(x,offset,tail,flags);
        for (unsigned mode=0;mode<4;++mode) failure(x,flags,mode,tail);
    }
    W report[]={normal_count,overlap_count,fault_count,sum};
    return std::fwrite(report,sizeof report,1,stdout)!=1;
}
