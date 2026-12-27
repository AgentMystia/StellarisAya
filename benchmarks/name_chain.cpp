// Local instrumented loop, at the parent addresses. Only arrays created
// by this process receive temporary read restrictions.
#include <algorithm>
#include <array>
#include <cstdint>
#include <csignal>
#include <csetjmp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#include "positions.h"

using W=uintptr_t;
extern "C" {
    W selected;
    W frame_sp;
    [[noreturn]] void invoke(W*,W,W,const void*);
}

asm(R"(
    .text
    .global invoke
    .type invoke,@function
invoke:
    sub $136,%rsp
    mov %rsp,frame_sp(%rip)
    movq $0x1573,-8(%rsp)
    mov %rcx,0x60(%rsp)
    mov %rdi,%r13
    mov %rsi,%rbx
    mov %rdx,%rbp
    mov $11,%eax
    mov $12,%ecx
    mov $13,%edx
    mov $14,%esi
    mov $15,%edi
    mov $16,%r8d
    mov $17,%r9d
    mov $18,%r10d
    mov $19,%r11d
    mov $20,%r14d
    mov $21,%r15d
    xor %r12d,%r12d
    jmp first_item
.size invoke,.-invoke
)");

namespace {
int variant,category,line_index;
void check(bool ok,int line) {
    if (!ok) {
        std::fprintf(stderr,"failure at %d variant %d category %d n %d\n",line,variant,category,line_index);
        std::abort();
    }
}
#define verify(x) check((x),__LINE__)
constexpr int page=4096;
constexpr int regs[16]={REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,REG_RSP,
                        REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15};
void access_page(W x,int access) {
    if (mprotect(reinterpret_cast<void*>(x),page,access)) _exit(102);
}
struct Buffer {
    unsigned char* p;
    Buffer() {
        auto a=mmap(nullptr,page*3,PROT_NONE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
        verify(a!=MAP_FAILED);
        p=static_cast<unsigned char*>(a)+page;
        enable();
    }
    void enable() const { access_page(W(p),PROT_READ|PROT_WRITE); }
    ~Buffer() { verify(!munmap(p-page,page*3)); }
    unsigned char* fill(int n,bool at_end,int j,int value) const {
        enable();
        std::memset(p,93,page);
        auto start=at_end?p+page-n:p;
        if (j<n) start[j]=static_cast<unsigned char>(value);
        return start;
    }
};
struct Row {
    W zeros[4];
    W text,len;
    void set(const void* str,W n) { text=W(str); len=n; }
};
static_assert(sizeof(Row)==48);
constexpr W hit=0x1076230,miss=0x1076240;
struct State { W values[16]; W addr,pc,flags,word; };
volatile State trace[4];
// A group runs at most four different inputs per variant. Each comparison
// must use the stock record from the same ordinal input, including n=0.
State stock[4][4];
unsigned ordinals[5]{},current;
volatile std::sig_atomic_t phase,seen;
volatile W name_base,key_base,index_at,late_slot,late_row;
sigjmp_buf finish;
alignas(64) unsigned char alt[65536];
void capture(int sig,siginfo_t* info,void* raw) {
    auto r=static_cast<ucontext_t*>(raw)->uc_mcontext.gregs;
    if (seen>=4) _exit(103);
    auto& t=trace[seen];
    for (int j=0;j<16;++j) t.values[j]=W(r[regs[j]]);
    t.addr=W(info->si_addr);
    t.pc=W(r[REG_RIP]);
    t.flags=W(r[REG_EFL]);
    t.word=*reinterpret_cast<const volatile W*>(frame_sp-8);
    seen=seen+1;
    if (sig==SIGILL) {
        if ((t.pc!=hit && t.pc!=miss) || (phase!=0 && phase!=4)) _exit(104);
        siglongjmp(finish,1);
    }
    if (sig!=SIGSEGV || info->si_code!=SEGV_ACCERR) _exit(105);
    if (!phase) siglongjmp(finish,2);
    if (phase==1 && t.addr==name_base) {
        access_page(name_base,PROT_READ);
        access_page(key_base,PROT_NONE);
        phase=2;
    } else if (phase==2 && t.addr==key_base+index_at) {
        access_page(key_base,PROT_READ|PROT_WRITE);
        *reinterpret_cast<volatile unsigned char*>(key_base+index_at)=41;
        access_page(name_base,PROT_NONE);
        phase=3;
    } else if (phase==3 && t.addr==name_base+index_at) {
        access_page(name_base,PROT_READ|PROT_WRITE);
        *reinterpret_cast<volatile unsigned char*>(name_base+index_at)=7;
        if (late_slot) *reinterpret_cast<volatile W*>(late_slot)=late_row;
        phase=4;
    } else _exit(106);
}

struct Counts {
    unsigned normal=0,failed=0,changed=0,published=0,next_fault=0,stack_diff=0,flags=0;
} sums[5];
void same(int idx,W pc,bool in_row) {
    auto& now=trace[idx];
    auto& old=stock[current][idx];
    verify(now.pc==pc);
    if (!variant) {
        for (int j=0;j<16;++j) old.values[j]=now.values[j];
        old.addr=now.addr;
        old.flags=now.flags;
        old.word=now.word;
    }
    verify(now.addr==old.addr && now.word==old.word);
    for (int j=0;j<16;++j) {
        if (in_row && variant==4 && regs[j]==REG_RSP) {
            verify(now.values[j]+8==old.values[j]);
            ++sums[variant].stack_diff;
        } else {
            if (now.values[j]!=old.values[j])
                std::fprintf(stderr,"GPR %d pc %lx got %lx old %lx\n",j,pc,W(now.values[j]),old.values[j]);
            verify(now.values[j]==old.values[j]);
        }
    }
    if (now.flags!=old.flags) ++sums[variant].flags;
    verify(now.flags==old.flags);
}

void trial(W* rows,W count,W size,const void* key,int expect, W failure=0,int position=-1) {
    current=ordinals[variant]++%4;
    selected=starts[variant];
    seen=0;
    int status=sigsetjmp(finish,1);
    if (!status) invoke(rows,count,size,key);
    auto& c=sums[variant];
    if (expect<0) {
        verify(status==2 && seen==1 && trace[0].addr==failure);
        same(0,positions[variant][position],position>=4);
        if (position>=4) ++c.next_fault;
        else ++c.failed;
        return;
    }
    verify(status==1 && seen==(phase==4?4:1));
    if (phase==4) {
        same(0,positions[variant][1],false);
        same(1,positions[variant][2],false);
        same(2,positions[variant][3],false);
        verify(trace[2].values[2]==41);
        if (late_slot) ++c.published;
        ++c.changed;
    } else ++c.normal;
    same(seen-1,W(expect)==count?miss:hit,false);
    verify(trace[seen-1].values[12]==W(expect));
    phase=0;
}
}

int main() {
    verify(sysconf(_SC_PAGESIZE)==page);
    stack_t stack{};
    stack.ss_sp=alt;
    stack.ss_size=sizeof alt;
    verify(!sigaltstack(&stack,nullptr));
    struct sigaction action{};
    action.sa_flags=SA_SIGINFO|SA_ONSTACK;
    action.sa_sigaction=capture;
    verify(!sigaction(SIGILL,&action,nullptr) && !sigaction(SIGSEGV,&action,nullptr));
    Buffer x,y,z;
    Row a{},pre{},match{},zero{};
    unsigned char different[40]{};
    std::fill(different,different+40,55);
    pre.set(different,32);
    zero.set(nullptr,0);
    W rows[5]={W(&pre),W(&a),W(&pre),W(&match),W(&match)};
    for (int n=0;n<=32;++n) {
        line_index=n;
        for (int offset:{0,1}) {
            int prior=1-offset;
            category=0;
            for (int mode=0;mode<4;++mode) for (int i=0;i<=n;++i) for (int s:{1,-1}) {
                auto p=x.fill(n,mode&1,i,s>0?255:0);
                auto q=y.fill(n,mode&2,i,s>0?0:255);
                a.set(p,n);
                match.set(q,n);
                for (variant=0;variant<5;++variant) {
                    trial(rows+offset,5-offset,n,q,i==n?prior:3-offset);
                    a.set(q,n);
                    trial(rows+offset,2-offset,n,q,prior);
                    a.set(p,n);
                }
            }
            for (int i=0;i<n;++i) {
                category=1;
                for (variant=0;variant<5;++variant) {
                    auto p=x.fill(i,true,0,56);
                    auto q=y.fill(i,true,0,58);
                    a.set(p,n);
                    trial(rows+1,1,n,q,-1,W(y.p+page),0);
                    trial(rows+offset,2-offset,n,y.p,-1,W(x.p+page),1);
                }
                category=2;
                for (int change:{0,1}) for (variant=0;variant<5;++variant) {
                    auto p=x.fill(n,false,i,201);
                    auto q=y.fill(n,false,i,87);
                    a.set(p,n);
                    match.set(q,n);
                    rows[2]=W(&pre);
                    name_base=W(p);
                    key_base=W(q);
                    index_at=W(i);
                    late_slot=change?W(rows+2):0;
                    late_row=W(&match);
                    access_page(name_base,PROT_NONE);
                    phase=1;
                    trial(rows+offset,change?4-offset:2-offset,n,q,2-offset);
                    verify(p[i]==7 && q[i]==41);
                    rows[2]=W(&pre);
                }
            }
        }
        if (!n) continue;
        category=3;
        auto q=y.fill(n,false,0,77);
        for (variant=0;variant<5;++variant) {
            auto slot=reinterpret_cast<W*>(z.p+page-8);
            slot[0]=W(&pre);
            trial(slot,2,n,q,-1,W(z.p+page),4);
            W fault[2]={W(&pre),W(z.p+page-40)};
            trial(fault,2,n,q,-1,W(z.p+page),5);
            *reinterpret_cast<W*>(z.p)=n;
            fault[1]=W(z.p-40);
            trial(fault,2,n,q,-1,W(z.p-8),6);
        }
        category=4;
        match.set(q,n);
        W empty[]={W(&pre),W(&zero),W(&match)};
        for (variant=0;variant<5;++variant) {
            trial(empty,3,n,q,2);
            trial(empty,2,n,q,2);
            W longer[]={W(&pre),W(&match)};
            trial(longer,2,33,q,2);
            trial(longer,2,W(-1),q,2);
        }
    }
    for (const auto& c:sums)
        std::printf("%u %u %u %u %u %u %u\n",c.normal,c.failed,c.changed,c.published,
                    c.next_fault,c.stack_diff,c.flags);
}
