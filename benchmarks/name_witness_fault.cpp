// Additional tests for name_chain.cpp. All buffers belong to this fixture.
namespace {
volatile std::sig_atomic_t hit_count;
volatile W row_page, private_page, fault_rip[3], fault_address[3], value_eax, stop_rip;
void alter(int sig,siginfo_t* info,void* raw) {
    auto regs=static_cast<ucontext_t*>(raw)->uc_mcontext.gregs;
    auto pc=W(regs[REG_RIP]);
    if (sig==SIGILL) {
        stop_rip=pc;
        siglongjmp(finish,1);
    }
    if (sig!=SIGSEGV || info->si_code!=SEGV_ACCERR || hit_count>=3) _exit(109);
    auto i=hit_count;
    auto addr=W(info->si_addr);
    fault_rip[i]=pc;
    fault_address[i]=addr;
    hit_count=i+1;
    if (!i) value_eax=W(regs[REG_RAX]);
    if (i==0 && addr==row_page+0x28) {
        access_page(row_page,PROT_READ);
        access_page(private_page,PROT_NONE);
        return;
    }
    siglongjmp(finish,2);
}
void intervening(bool prefix) {
    Buffer p,q,r;
    auto key=q.fill(27,false,27,100);
    auto text=p.fill(25,false,prefix?25:0,201);
    Row before{};
    before.set(text,25);
    auto blocked=reinterpret_cast<Row*>(r.p);
    blocked->set(r.p+48,25);
    std::memset(r.p+48,55,25);
    W rows[2]={W(&before),W(blocked)};
    row_page=W(r.p);
    private_page=W(q.p);
    for (variant=0;variant<2;++variant) {
        q.enable();
        access_page(row_page,PROT_NONE);
        selected=starts[variant];
        hit_count=0;
        stop_rip=0;
        int status=sigsetjmp(finish,1);
        if (!status) invoke(rows,2,27,key);
        verify(hit_count>=1 && fault_address[0]==row_page+0x28);
        verify((status==1 && hit_count==1 && stop_rip==miss) ||
               (status==2 && hit_count==2 && fault_address[1]==private_page));
        std::printf("%d %d %d %d %lu %lu %lu\n",int(prefix),variant,status,int(hit_count),
                    W(fault_rip[0]),W(hit_count==2?fault_rip[1]:0),W(value_eax));
    }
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
    action.sa_sigaction=alter;
    verify(!sigaction(SIGILL,&action,nullptr) && !sigaction(SIGSEGV,&action,nullptr));
    intervening(false);
    intervening(true);
}
