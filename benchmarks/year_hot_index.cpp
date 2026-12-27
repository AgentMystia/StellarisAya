// Included after the frozen year_hot.cpp input definitions.
extern "C" void year_index_bad(Word);
static U bucket(U k) {
    U h=2166136261u;
    for (unsigned i=0;i!=4;++i) {
        h=(h^(k&255))*16777619u;
        k>>=8;
    }
    return h;
}

static __attribute__((noinline)) void index_fault(U k) {
    if (!sigsetjmp(next,1)) {
        active=1;
        year_index_bad(0xa5a5abcd00000000ULL|k);
        _exit(8);
    }
    if (active || fields[15]!=0x1ca2b89 || fields[0]!=bucket(k)) _exit(9);
    Word record[22];
    for (unsigned i=0;i<22;++i) record[i]=fields[i];
    if (std::fwrite(record,sizeof record,1,stdout)!=1) _exit(10);
}

static int index_faults() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) ||
        mprotect(table,8192,PROT_READ) || mprotect(table+8192,4096,PROT_NONE)) return 1;
    // Exercise every possible low word, then every possible high word.
    for (unsigned id=0;id<131072;++id) {
        const U k=id<65536?id:((id<<16)|((id*29+17)&65535));
        index_fault(k);
    }
    return std::fflush(stdout)!=0;
}

static Slot hash_slot[many][514];
static U index_keys[many];
static void index_trial(bool timed) {
    constexpr std::array<U,12> ns{0,1,4,8,21,47,60,107,108,114,126,214};
    constexpr U other=598;
    for (U n:ns) for (U mode=0;mode<5;++mode) {
        prepare(n,0);
        catalog[other].words[0xa8/4]=0x20;
        U seed=27144646;
        for (U k=0;k<many;++k) {
            auto& cells=hash_slot[k];
            std::memset(cells,0,sizeof cells);
            seed=1664525u*seed+1013904223u;
            const U low=(seed&0x7fff)+4096;
            const bool high=mode==1 || (mode==2 && (k&1)) || (mode==3 && (seed>>29)==1) || mode==4;
            const U upper=mode==4?0x80000000u:(seed|0x10000)&0xffff0000u;
            const U id=low|(high?upper:0);
            index_keys[k]=id;
            // Each object has its own backing map. A wrong bucket falls
            // through to an absent default key, without indexing by id.
            const U place=bucket(id)&511;
            cells[place]={1,id,other};
            vessels[k].map=cells;
            vessels[k].mask=511;
            vessels[k].count=1;
            wanted[k]=0;
            if (n) {
                const U pos=(k*13+7)%n;
                auto& obj=output[k];
                obj.key[pos]=other;
                wanted[k]=17+k;
                obj.rows[pos]={wanted[k],other,0};
            }
            if (ship(&vessels[k],&output[k],id)!=wanted[k]) std::abort();
        }
        const U count=timed?131072:many;
        Word sum=0,expected=0;
        for (I a:wanted) expected+=Word(a);
        const Word before=timed?tick():0;
        for (U i=0;i<count;++i) {
            const U k=i&(many-1);
            sum+=Word(ship(&vessels[k],&output[k],index_keys[k]));
        }
        const Word elapsed=timed?tick()-before:0;
        if (sum!=expected*(count/many)) std::abort();
        std::printf("index 0 %u %u %u %lu %lu\n",n,mode,count,sum,elapsed);
    }
}
