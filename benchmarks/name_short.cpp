// The only memory mappings changed here are two arrays allocated by this test process.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <csetjmp>
#include <cstring>
#include <initializer_list>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

using W=uintptr_t;
using Method=int (*)(const void*,const void*,size_t);
extern "C" {
    int func_o(const void*,const void*,size_t);
    int func_d(const void*,const void*,size_t);
    int func_f(const void*,const void*,size_t);
    int func_b(const void*,const void*,size_t);
    int func_t(const void*,const void*,size_t);
    Method current_method;
    int invoke(const void*,const void*,size_t);
}

// Start every comparison at the same stack depth and with identical GPRs.
// The target is held outside of both string buffers.
asm(R"(
.text
.globl invoke
.type invoke,@function
invoke:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    sub $8,%rsp
    mov $1,%eax
    mov $2,%ebx
    mov $3,%ecx
    mov $4,%ebp
    mov $8,%r8d
    mov $9,%r9d
    mov $10,%r10d
    mov $11,%r11d
    mov $12,%r12d
    mov $13,%r13d
    mov $14,%r14d
    mov $15,%r15d
    call *current_method(%rip)
    add $8,%rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
.size invoke,.-invoke
)");

namespace {
void expect(bool ok) { if (!ok) std::abort(); }
constexpr int pagesize=4096;
void access_page(W b,int mode) {
    if (mprotect(reinterpret_cast<void*>(b),pagesize,mode)) _exit(117);
}
struct Array {
    unsigned char* p;
    Array() {
        auto v=mmap(nullptr,3*pagesize,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        expect(v!=MAP_FAILED);
        p=static_cast<unsigned char*>(v)+pagesize;
    }
    ~Array() { expect(!munmap(p-pagesize,3*pagesize)); }
    unsigned char* fill(int n,bool end,int position,int value) {
        access_page(W(p),PROT_READ|PROT_WRITE);
        std::memset(p,93,pagesize);
        auto a=end?p+pagesize-n:p;
        if (position<n) a[position]=value;
        return a;
    }
};
struct RegisterSet { W gprs[16]; W flags,pc,address; };
static constexpr int registers[16]={
    REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,REG_RSP,
    REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15
};
static volatile RegisterSet events[3];
static volatile std::sig_atomic_t armed,phase;
static volatile W xbase,ybase,pos;
static sigjmp_buf recover;

void observe(int sig,siginfo_t* info,void* frame) {
    if (sig!=SIGSEGV || !armed || info->si_code!=SEGV_ACCERR || phase>3) _exit(118);
    auto& out=events[phase?phase-1:0];
    auto r=static_cast<ucontext_t*>(frame)->uc_mcontext.gregs;
    for (int i=0;i<16;++i) out.gprs[i]=W(r[registers[i]]);
    out.pc=W(r[REG_RIP])-W(current_method);
    out.address=W(info->si_addr);
    out.flags=W(r[REG_EFL]);
    if (phase==0) siglongjmp(recover,1);
    if (phase==1 && out.address==xbase) {
        access_page(xbase,PROT_READ);
        access_page(ybase,PROT_NONE);
        phase=2;
    } else if (phase==2 && out.address==ybase+pos) {
        access_page(ybase,PROT_READ|PROT_WRITE);
        *reinterpret_cast<volatile unsigned char*>(ybase+pos)=41;
        access_page(xbase,PROT_NONE);
        phase=3;
    } else if (phase==3 && out.address==xbase+pos) {
        access_page(xbase,PROT_READ|PROT_WRITE);
        *reinterpret_cast<volatile unsigned char*>(xbase+pos)=7;
        phase=4;
    } else _exit(119);
}
void fault(void* x,void* y,int n,W at) {
    if (!sigsetjmp(recover,1)) {
        armed=1;
        invoke(x,y,n);
        std::abort();
    }
    armed=0;
    expect(events[0].address==at);
}

struct Counts {
    unsigned calls=0,failures=0,changed=0,flag_diffs=0;
    unsigned long long bits=0;
};
static RegisterSet before[5];
void compare(int index,int which,Counts& counts,int point,int i) {
    auto const& event=events[index];
    auto& prior=before[point];
    auto start=(which==3 && i==0)?first_reread[which]:later_reread[which];
    W pc=point==0?24:point<=2?30:point==3?start:(
        which==3 && !i?first_last[which]:later_last[which]);
    expect(event.pc==pc);
    if (!which) {
        for (int j=0;j<16;++j) prior.gprs[j]=event.gprs[j];
        prior.address=event.address;
        prior.flags=event.flags;
    }
    expect(prior.address==event.address);
    for (int j=0;j<16;++j) expect(prior.gprs[j]==event.gprs[j]);
    if (prior.flags!=event.flags) {
        ++counts.flag_diffs;
        counts.bits|=prior.flags^event.flags;
    }
}
}

int main() {
    expect(sysconf(_SC_PAGESIZE)==pagesize);
    struct sigaction act{};
    act.sa_sigaction=observe;
    act.sa_flags=SA_SIGINFO;
    expect(!sigaction(SIGSEGV,&act,nullptr));
    Method fn[]={func_o,func_d,func_f,func_b,func_t};
    Array x,y;
    Counts totals[5]{};
    for (int n=0;n<=32;++n) {
        for (int mode=0;mode<4;++mode) for (int i=0;i<=n;++i)
            for (int sign:{1,-1}) {
                auto a=x.fill(n,mode&1,i,sign>0?255:0);
                auto b=y.fill(n,mode&2,i,sign>0?0:255);
                for (int which=0;which<5;++which) {
                    current_method=fn[which];
                    expect(invoke(a,b,n)==(i<n?255*sign:0));
                    expect(invoke(a,a,n)==0);
                    totals[which].calls+=2;
                }
            }
        for (int i=0;i<n;++i) for (int which=0;which<5;++which) {
            current_method=fn[which];
            auto& count=totals[which];
            auto a=x.fill(i,true,0,11);
            auto b=y.fill(i,true,0,12);
            fault(a,b,n,W(y.p+pagesize));
            compare(0,which,count,0,i);
            fault(a,y.p,n,W(x.p+pagesize));
            compare(0,which,count,1,i);
            count.failures+=2;
            a=x.fill(n,false,i,201);
            b=y.fill(n,false,i,87);
            xbase=W(a);
            ybase=W(b);
            pos=i;
            access_page(xbase,PROT_NONE);
            armed=1;
            phase=1;
            expect(invoke(a,b,n)==-34 && phase==4);
            phase=0;
            armed=0;
            for (int j=0;j<3;++j) compare(j,which,count,j+2,i);
            ++count.changed;
        }
    }
    for (auto const& c:totals)
        std::printf("%u %u %u %u %llu\n",c.calls,c.failures,c.changed,c.flag_diffs,c.bits);
}
