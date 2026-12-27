// Call the two bounded, position-independent libc fragments and the verifier's
// dynamically bound bcmp. The executable is a disposable offline test fixture.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <csetjmp>
#include <initializer_list>
#include <dlfcn.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using Word = std::uintptr_t;
using Compare = int (*)(const void *, const void *, std::size_t);
extern "C" int local_copy(const void *, const void *, std::size_t);
extern "C" int system_copy(const void *, const void *, std::size_t);

static void check(bool condition) {
    if (!condition) std::abort();
}

static sigjmp_buf resume;
static volatile std::sig_atomic_t armed;
static volatile Word fault_pc, fault_address;
static volatile std::sig_atomic_t phase;
static volatile Word watched, reread, first, second, position;

// Only the test process's two artificial input pages are involved. Make the
// next load fault, so both the PC and the byte selected by BSF are observable.
static void permission(Word page,int flags) {
    if (mprotect(reinterpret_cast<void *>(page),4096,flags)) _exit(131);
}

static void fault(int sig, siginfo_t *info, void *context) {
    if (!armed || sig != SIGSEGV || info->si_code != SEGV_ACCERR) _exit(130);
    fault_pc = static_cast<ucontext_t *>(context)->uc_mcontext.gregs[REG_RIP];
    fault_address = reinterpret_cast<Word>(info->si_addr);
    if (phase) {
        if (phase==1 && fault_pc==watched+6 && fault_address==first) {
            permission(first,PROT_READ);
            permission(second,PROT_NONE);
            phase=2;
        } else if (phase==2 && fault_pc==reread && fault_address==second+position) {
            permission(second,PROT_READ|PROT_WRITE);
            reinterpret_cast<unsigned char *>(second)[position]=41;
            permission(second,PROT_READ);
            permission(first,PROT_NONE);
            phase=3;
        } else if (phase==3 && fault_pc==reread+4 && fault_address==first+position) {
            permission(first,PROT_READ|PROT_WRITE);
            reinterpret_cast<unsigned char *>(first)[position]=7;
            permission(first,PROT_READ);
            phase=4;
        } else _exit(132);
        return;
    }
    siglongjmp(resume, 1);
}

struct Page {
    static constexpr unsigned size=4096;
    unsigned char *p;
    Page() {
        auto start = mmap(nullptr,3*size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        check(start != MAP_FAILED);
        p = static_cast<unsigned char *>(start)+size;
    }
    ~Page() { check(!munmap(p-size,3*size)); }
    void access(int protection) { check(!mprotect(p,size,protection)); }
    unsigned char *init(int n,bool tail,int mismatch,int byte) {
        access(PROT_READ|PROT_WRITE);
        std::memset(p,99,size);
        auto *at = tail ? p+size-n : p;
        if (mismatch<n) at[mismatch]=static_cast<unsigned char>(byte);
        access(PROT_READ);
        return at;
    }
};

static void failing(Compare fn,const void *left,const void *right,
                    int n,Word pc,Word address) {
    if (!sigsetjmp(resume,1)) {
        armed=1;
        fn(left,right,n);
        std::abort();
    }
    armed=0;
    check(fault_pc==pc && fault_address==address);
}

static void verify(Compare fn, bool system) {
    Page a,b;
    unsigned exact=0, faults=0, reload=0;
    const Word load=reinterpret_cast<Word>(fn)+(system?24:20);
    for (int n=0; n<=32; ++n) {
        for (int sides=0; sides<4; ++sides) {
            for (int mismatch=0; mismatch<=n; ++mismatch) {
                for (int sign : {-1,1}) {
                    auto *x=a.init(n,sides&1,mismatch,sign>0 ? 255 : 0);
                    auto *y=b.init(n,sides&2,mismatch,sign>0 ? 0 : 255);
                    check(fn(x,y,n)==(mismatch<n ? sign*255 : 0));
                    check(fn(x,x,n)==0);
                    exact+=2;
                }
            }
        }
        for (int valid=0; valid<n; ++valid) {
            auto *x=a.init(valid,true,0,1);
            auto *y=b.init(valid,true,0,2);
            // Both fail. The query [RSI] must be observed first.
            failing(fn,x,y,n,load,reinterpret_cast<Word>(b.p+Page::size));
            // Readable query. Even an earlier difference cannot hide [RDI].
            failing(fn,x,b.p,n,load+6,reinterpret_cast<Word>(a.p+Page::size));
            faults+=2;
            x=a.init(n,false,valid,201);
            y=b.init(n,false,valid,87);
            watched=load;
            reread=reinterpret_cast<Word>(fn)+0x33;
            first=reinterpret_cast<Word>(x);
            second=reinterpret_cast<Word>(y);
            position=valid;
            a.access(PROT_NONE);
            armed=1;
            phase=1;
            check(fn(x,y,n)==7-41);
            check(phase==4);
            phase=0;
            armed=0;
            ++reload;
        }
    }
    std::printf("%u %u %u\n",exact,faults,reload);
}

int main() {
    check(sysconf(_SC_PAGESIZE)==4096);
    struct sigaction act{};
    act.sa_sigaction=fault;
    act.sa_flags=SA_SIGINFO;
    check(!sigaction(SIGSEGV,&act,nullptr));
    const auto fn=reinterpret_cast<Compare>(dlsym(RTLD_DEFAULT,"bcmp"));
    Dl_info info{};
    check(fn && dladdr(reinterpret_cast<void *>(fn),&info));
    check(reinterpret_cast<Word>(fn)-reinterpret_cast<Word>(info.dli_fbase)==0x1721c0);
    check(!std::memcmp(reinterpret_cast<void *>(fn),reinterpret_cast<void *>(local_copy),62));
    verify(fn,false);
    verify(local_copy,false);
    verify(system_copy,true);
}
