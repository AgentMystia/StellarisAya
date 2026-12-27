// Included after the immutable year_hot.cpp fixture definitions.
extern "C" void bad_ship(Vessel*,Modifier*,Word);

static void trap(Vessel* vessel,Modifier* vec) {
    if (!sigsetjmp(next,1)) {
        active=1;
        bad_ship(vessel,vec,0xfeed123400000000ULL|target);
        _exit(8);
    }
    if (active) _exit(9);
    Word record[22];
    for (unsigned i=0;i<22;++i) record[i]=fields[i];
    if (std::fwrite(record,sizeof record,1,stdout)!=1) _exit(10);
}

static int ship_signals() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    unsigned char* const guard=table+8192;
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) ||
        mprotect(guard,4096,PROT_NONE)) return 1;
    constexpr U second=598;
    definitions=catalog;
    for (U id:{target,second}) catalog[id].words[0xa8/4]=32;
    for (U n:signal_lengths) {
        auto& v=vessels[0];
        auto& vec=output[0];
        v={};
        v.map=relations[0];
        v.map[0]={1,target,second};
        v.count=1;
        vec=make(keys[0],values[0],n,n);
        if (n && n<=0x7fffffffU) {
            for (U q=0;q<n && q<=1025;++q) {
                if (q>65 && q!=n-1 && q!=107 && q!=108 && q!=114 && q<1022) continue;
                for (unsigned tail=0;tail<4;++tail) {
                    auto* ptr=guard-4*q-tail;
                    std::memset(ptr,0x33,4*q+tail);
                    vec.key=reinterpret_cast<U*>(ptr);
                    trap(&v,&vec);
                    if (q) {
                        // The first element satisfies the first search.
                        // The second reaches the unreadable word.
                        std::memcpy(ptr,&target,sizeof target);
                        trap(&v,&vec);
                    }
                }
            }
        }
        if (n>1025 && n<=0x7fffffffU) continue;
        vec=make(keys[0],values[0],n,n);
        std::memset(keys[0],0,sizeof keys[0]);
        trap(reinterpret_cast<Vessel*>(guard-0xa6c),&vec);
        v.map=reinterpret_cast<Slot*>(guard);
        trap(&v,&vec);
        v.map=relations[0];
        if (n && n<=1025) {
            vec.rows=reinterpret_cast<Row*>(guard);
            vec.key[0]=target;
            trap(&v,&vec);
            vec.key[0]=second;
            trap(&v,&vec);
        }
    }
    trap(&vessels[0],reinterpret_cast<Modifier*>(guard-0x1c));
    return std::fflush(stdout)!=0;
}

static Slot buckets[many][3];
static U primary[many];

static void both_trial(bool timed) {
    // The three groups of four were recovered from the caller packets.
    constexpr U ids[]={34,36,443,35,41,43,444,42,51,53,445,52};
    constexpr U fallback=607;
    for (U n:paired_lengths) for (U mode=0;mode<8;++mode) {
        prepare(n,0);
        for (U k=0;k<many;++k) {
            auto& vec=output[k];
            auto& v=vessels[k];
            auto& slot=buckets[k];
            const U first=ids[k%12],mapped=ids[(k+1)%12];
            primary[k]=first;
            const U second=mode==4?fallback:mode==6?first:mapped;
            for (U id:{first,second}) catalog[id].words[0xa8/4]=32;
            v={};
            v.map=slot;
            v.count=1;
            std::memset(slot,0,sizeof slot);
            if (mode==5 || mode==7) {
                slot[0]={1,902,901};
                slot[1]={2,first,second};
                v.extra=1;
                v.count=2;
            } else if (mode!=4) {
                slot[0]={1,first,second};
            } else {
                v.count=0;
            }
            U a=0,b=n;
            switch (mode) {
                case 0: break;
                case 1: a=n; b=0; break;
                case 2: a=n-1; b=0; break;
                case 3: b=n-1; break;
                case 4: a=n; b=n-1; break;
                case 5: a=(17*k+3)%n; b=(11*k+7)%n; break;
                case 6: a=n/2; break;
                case 7: a=0; b=n>1?1:n; break;
            }
            for (U j=0;j<n;++j) {
                const U id=j==a?first:j==b?second:mode==6 && j>a?first:700+j;
                vec.key[j]=id;
                vec.rows[j]={I((j*7001+k*2917)%200003)-20000,id,0};
            }
            wanted[k]=0;
            for (U id:{first,second}) {
                for (U j=0;j<n;++j) {
                    if (vec.key[j]!=id) continue;
                    wanted[k]+=std::clamp<I>(vec.rows[j].amount,0,100000);
                    break;
                }
            }
            if (ship(&v,&vec,first)!=wanted[k]) std::abort();
        }
        Word expected=0,sum=0;
        for (I a:wanted) expected+=Word(a);
        const U count=timed?131072:many;
        const Word before=timed?tick():0;
        for (U i=0;i<count;++i) {
            const U k=i&(many-1);
            sum+=Word(ship(&vessels[k],&output[k],primary[k]));
        }
        const Word elapsed=timed?tick()-before:0;
        if (sum!=expected*(count/many)) std::abort();
        std::printf("paired 0 %u %u %u %lu %lu\n",n,mode,count,sum,elapsed);
    }
}

int main(int argc,char** argv) {
    if (argc==2 && !std::strcmp(argv[1],"ship_signals")) return ship_signals();
    const bool timed=argc==2 && !std::strcmp(argv[1],"time");
    if (!timed && argc!=1) return 2;
    vessel_trial(timed);
    both_trial(timed);
    return std::fflush(stdout)!=0;
}
