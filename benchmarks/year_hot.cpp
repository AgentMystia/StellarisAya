// Linked only into a private parent fixture. The stock merge and the two
// real append functions run on independent, in-capacity modifier vectors.
#include <array>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <cstdlib>

extern "C" {
void fault_ship_a(Word,Word,Word,Word);
void fault_ship_b(Word,Word,Word,Word);
void fault_combine(Word,Word,Word,Word);
void fault_scale(Word,Word,Word,Word);
}

static int faults() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) ||
        mprotect(table,8192,PROT_READ) || mprotect(table+8192,4096,PROT_NONE)) return 1;
    constexpr Query routines[]={fault_combine,fault_scale,fault_ship_a,fault_ship_b};
    constexpr Word cursors[]={0,Word{1}<<32,~Word{3}};
    constexpr Word statuses[]={0x202,0xad7};
    for (auto fn:routines)
        for (Word n=0;n<=1025;++n) {
            if (n>=68 && n!=80 && n!=118 && n!=206 && n<1023) continue;
            for (Word tail=0;tail<4;++tail)
                for (Word cursor:cursors)
                    for (Word flags:statuses) exercise(fn,n,tail,cursor,flags);
        }
    return std::fflush(stdout)!=0;
}

using U=std::uint32_t;
using I=std::int64_t;
struct Row { I amount; U id, padding; };
struct Modifier {
    Word reserved[2];
    U* key;
    U capacity, count;
    Word reserved2[3];
    Row* rows;
    U row_capacity, row_count;
    U reserved3[25];
    U mask;
    Word tail[16];
};
struct Definition { U words[44]; };
struct Slot { U distance,id,other; };
struct Vessel {
    std::byte reserved[0xa60];
    Slot* map;
    U count, mask, extra;
};
static_assert(sizeof(Slot)==12 && offsetof(Vessel,mask)==0xa6c && offsetof(Vessel,extra)==0xa70);
static_assert(sizeof(Row)==16 && sizeof(Definition)==176);
static_assert(offsetof(Modifier,key)==0x10 && offsetof(Modifier,rows)==0x38 &&
              offsetof(Modifier,mask)==0xac);
extern "C" {
void merge(Modifier*,const Modifier*,Word,I,Word,Word);
I ship(const Vessel*,const Modifier*,U);
extern Definition* definitions;
}

static constexpr U target=597;
static constexpr U many=32;
static constexpr U sizes[]={0,1,4,8,16,17,20,31,32,47,80,118,206,337};
static Definition catalog[1024];
alignas(4096) static U keys[many][2048];
alignas(4096) static Row values[many][512];
static Modifier output[many],source;
static U src_key=target;
static Row src_value{100000,target,0};
static U at[many];
static Vessel vessels[many];
static Slot relations[many][2];
static I wanted[many];
static Word tick() {
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)) std::abort();
    return Word(ts.tv_sec)*1000000000+ts.tv_nsec;
}

static Modifier make(U* ids,Row* rows,U count,U capacity) {
    Modifier obj{};
    obj.reserved[0]=0x45425f0;
    obj.key=ids;
    obj.rows=rows;
    obj.count=obj.row_count=count;
    obj.capacity=obj.row_capacity=capacity;
    obj.mask=1;
    return obj;
}

static void prepare(U n,U mode) {
    definitions=catalog;
    catalog[target].words[0x9c/4]=1;
    catalog[target].words[0xa8/4]=0x107;
    source=make(&src_key,&src_value,1,1);
    U seed=27144646;
    for (U i=0;i<many;++i) {
        // Include a valid item with its first bytes just ahead of a page
        // boundary. A separate test puts an inaccessible mapping there.
        const U offset=i%4==3?1023:(i*23)%256;
        output[i]=make(keys[i]+offset,values[i]+3*i,n,n+1);
        seed=seed*1664525u+1013904223u;
        at[i]=mode==0?n:mode==1?0:mode==2?n-1:(seed>>16)%(n+1);
        for (U j=0;j<=n;++j) {
            const U id=(j==at[i] && j<n)?target:j;
            output[i].key[j]=id;
            output[i].rows[j]=Row{0,id,0};
        }
    }
}

static Word calls(U n,I factor,U iterations,bool validate) {
    Word sum=0;
    for (U i=0;i<iterations;++i) {
        const U k=i&(many-1), pos=at[k];
        auto& dst=output[k];
        dst.count=dst.row_count=n;
        dst.rows[pos].amount=0;
        merge(&dst,&source,0,factor,1,0);
        const Row row=dst.rows[pos];
        if (validate && (dst.count!=n+(pos==n) || dst.row_count!=dst.count ||
            dst.key[pos]!=target || row.amount!=factor || row.id!=target || row.padding ||
            catalog[target].words[0xa8/4]!=(pos==n?0x20000107u:0x107u))) {
            std::fprintf(stderr,"merge n=%u index=%u amount=%ld expected=%ld key=%u len=%u/%u marker=%x\n",
                         n,pos,long(row.amount),long(factor),row.id,dst.count,dst.row_count,
                         catalog[target].words[0xa8/4]);
            std::abort();
        }
        sum+=Word(row.amount)+dst.count+row.id;
        if (validate) catalog[target].words[0xa8/4]=0x107;
    }
    return sum;
}

static void trial(bool timed) {
    constexpr std::array<I,2> factors{100000,200000};
    for (const auto factor:factors) for (auto n:sizes) for (U mode=0;mode<4;++mode) {
        if (!n && mode) continue;
        prepare(n,mode);
        const Word expected=calls(n,factor,many,true);
        const U count=timed?131072:many;
        const Word before=timed?tick():0;
        const Word result=calls(n,factor,count,false);
        const Word elapsed=timed?tick()-before:0;
        if (result!=expected*(count/many)) std::abort();
        std::printf("merge %ld %u %u %u %lu %lu\n",long(factor),n,mode,count,result,elapsed);
    }
}

static void vessel_trial(bool timed) {
    constexpr U mapped=598,fallback=0x25f;
    constexpr I amounts[]={-37,0,12345,100000,100001,223456};
    for (auto n:sizes) for (U mode=0;mode<4;++mode) {
        if (!n && mode) continue;
        prepare(n,mode);
        for (U id:{target,mapped,fallback}) catalog[id].words[0xa8/4]=0x20;
        for (U k=0;k<many;++k) {
            const bool related=k%2;
            auto& obj=output[k];
            relations[k][0]={related?1u:0u,target,mapped};
            vessels[k].map=relations[k];
            vessels[k].count=related;
            const U second=related?mapped:fallback;
            if (n>=2 && mode) {
                const U pos=mode==1?1:mode==2?n-2:(k*11+3)%n;
                if (pos!=at[k]) obj.key[pos]=second;
            }
            wanted[k]=0;
            for (U j=0;j<n;++j) {
                auto amount=amounts[(j+k)%6];
                obj.rows[j]={amount,obj.key[j],0};
                if (obj.key[j]==target || obj.key[j]==second)
                    wanted[k]+=std::clamp<I>(amount,0,100000);
            }
            if (ship(&vessels[k],&obj,target)!=wanted[k]) std::abort();
        }
        const U count=timed?131072:many;
        Word sum=0,expected=0;
        for (I a:wanted) expected+=Word(a);
        const Word before=timed?tick():0;
        for (U i=0;i<count;++i) {
            const U k=i&(many-1);
            sum+=Word(ship(&vessels[k],&output[k],target));
        }
        const Word elapsed=timed?tick()-before:0;
        if (sum!=expected*(count/many)) std::abort();
        std::printf("ship 0 %u %u %u %lu %lu\n",n,mode,count,sum,elapsed);
    }
}

int main(int argc,char** argv) {
    if (argc==2 && !std::strcmp(argv[1],"faults")) return faults();
    const bool timed=argc==2 && !std::strcmp(argv[1],"time");
    if (!timed && argc!=1) return 2;
    trial(timed);
    vessel_trial(timed);
    return std::fflush(stdout)!=0;
}
