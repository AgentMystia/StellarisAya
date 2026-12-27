/* Linux 27144646. The two getters and parent are taken from the same
   labelled build. Only the two virtual identity getters are synthetic. */
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

using U=std::uint32_t;
using S=std::int32_t;
using W=std::uint64_t;
using Method=U(*)(const unsigned char *);
extern "C" unsigned char pair_parent(void *,const void *);

struct Row {
    W data;
    S type;
    U id;
};
static_assert(sizeof(Row)==16 && sizeof(Method)==8);
constexpr unsigned sizes[]={0,1,2,3,4,7,8,15,16,31,32,64,128,256,512,1024,4096};
constexpr unsigned lengths=std::size(sizes), common=5*lengths, tasks=common+5;
constexpr unsigned queries=512, repetitions=128;
alignas(64) static Row rows[4096];
alignas(64) static unsigned char owner[0x1e00];
struct alignas(64) Query {
    unsigned char raw[0x140];
    S n;
    unsigned answer;
};
static Query table[queries];
static W first=0,second=0;
static U get(const unsigned char *src) {
    U value;
    std::memcpy(&value,src,sizeof(value));
    return value;
}
static U one(const unsigned char *p) { ++first; return get(p+8); }
static U two(const unsigned char *p) { ++second; return get(p+12); }
static Method methods[14];
static void check(bool ok) { if(!ok) std::abort(); }
template<typename T> static void put(unsigned char *p,T x) {
    std::memcpy(p,&x,sizeof(x));
}
static W ns() {
    timespec t{};
    check(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)==0);
    return W(t.tv_sec)*1000000000+t.tv_nsec;
}
static U sample(U &s) {
    s^=s<<13;
    s^=s>>17;
    s^=s<<5;
    return s;
}
static void prepare(unsigned task) {
    const bool duplicate=task==common+3;
    const unsigned upper=task<common?sizes[task%lengths]:4096;
    for(unsigned i=0;i<4096;++i) {
        unsigned slot=duplicate?i/4:i;
        rows[i]={W(i),S(3*i/std::max(1u,upper)),slot*4+1};
    }
    U seed=27144646u+task;
    for(auto &item:table) {
        unsigned n=task==common+4?sizes[sample(seed)%lengths]:upper;
        // All lengths take a prefix of the same ordered table for this case.
        unsigned mode=task<common?task/lengths:4u;
        unsigned index=mode==0?0u:mode==1 && n?n-1:sample(seed)%std::max(n,1u);
        S type=rows[index].type;
        U id=rows[index].id;
        check(type>=0 && type<3);
        if(mode==2) { type=2; id=0xffffffffu; }
        if(mode==4 && (sample(seed)&1)) ++id;
        bool hit=n && mode!=2 && id==rows[index].id;
        if(task==common+2) { type=0; id=sample(seed)&3; hit=id>=rows[0].id; }
        item.answer=task==common || task==common+1 || hit;
        item.n=task==common+2?-1:S(n);
        auto p=item.raw+0x80;
        put(p,methods);
        put(p+8,task==common?0x84u:1u);
        put(p+12,task==common+1?0x84u:2u);
        put(p+0xb4,type);
        put(p-(type==0?8:type==1?0x68:0x28),id);
    }
}

static unsigned call(const Query &q) {
    put(owner+0x1de4,q.n);
    return pair_parent(owner,q.raw+0x80);
}

int main(int argc,char **argv) {
    check(argc==2);
    const unsigned index=unsigned(std::atoi(argv[1]));
    check(index<8 || index==255);
    methods[12]=one;
    methods[13]=two;
    put(owner+0x20,0x84u);
    put(owner+0x1dd8,rows);
    for(unsigned pos=0;pos<tasks;++pos) {
        unsigned task=index==255?pos:((index/2)*19+(index%2?tasks-1-pos:pos))%tasks;
        prepare(task);
        W expected=0;
        for(const auto &q:table) {
            check(call(q)==q.answer);
            expected+=q.answer;
        }
        first=second=0;
        W total=0,start=ns();
        for(unsigned r=0;r<repetitions;++r)
            for(const auto &q:table) total+=call(q);
        W elapsed=ns()-start;
        check(expected*repetitions==total && first==queries*repetitions &&
              second==(task==common?0:queries*repetitions));
        std::printf("%u %lu %lu %lu %lu\n",task,first,second,total,index==255?0ul:elapsed);
    }
}
