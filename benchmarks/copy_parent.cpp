// Full, preallocated modifier copy. All input records and definitions are synthetic.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string_view>

using U=std::uint32_t;
using I=std::int64_t;
using W=std::uint64_t;
struct Row { I amount; U id, padding; };
struct Definition { U words[44]; };
struct Modifier {
    W reserved[2];
    U* key;
    U capacity,count;
    W reserved2[3];
    Row* values;
    U room,size;
    W reserved3[11];
    W name;
    U kind,mask;
    unsigned char status;
    unsigned char last[7];
};
static_assert(offsetof(Modifier,values)==0x38 && offsetof(Modifier,room)==0x40);
static_assert(offsetof(Modifier,name)==0xa0 && offsetof(Modifier,status)==0xb0);
static_assert(sizeof(Modifier)==0xb8 && sizeof(Row)==16 && sizeof(Definition)==176);
extern "C" {
    void copy_parent(Modifier*,const Modifier*,I,U,U);
    extern Definition* definition_table;
}
namespace {
constexpr U limit=352;
using Keys=std::array<U,limit>;
using Records=std::array<Row,limit>;
struct alignas(64) Storage { Keys keys; Records rows; };
alignas(64) Definition table[1024]{};
Storage source,actual,reference;
Modifier from,to;
constexpr U sizes[]={0,1,4,7,8,16,47,118,203,206,337};
constexpr I factors[]={100000,50000,200000,0};
constexpr U total_cases=4*(1+(std::size(sizes)-1)*5);

void require(bool value) { if (!value) std::abort(); }
W clock_ns() {
    timespec elapsed{};
    require(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&elapsed)==0);
    return W(elapsed.tv_sec)*1000000000+elapsed.tv_nsec;
}

struct Case { U n,style; I scale; };
Case decode(U id) {
    const auto each=total_cases/4;
    U j=id%each;
    if (!j) return {0,0,factors[id/each]};
    return {sizes[(j-1)/5+1],(j-1)%5,factors[id/each]};
}

struct Expected { U inc,exc,count; Modifier fields; };
Expected prepare(Case entry,bool fallback=false) {
    const auto [n,style,scale]=entry;
    U inc=style==0 || style==1 ? ~0u : 1u;
    U exc=style==3 || style==4 ? 2u : 0u;
    definition_table=table;
    from={};
    from.key=source.keys.data();
    from.values=source.rows.data();
    from.capacity=from.room=limit;
    from.count=from.size=n;
    from.kind=91;
    from.mask=0x91234678;
    from.status=3;
    to={};
    to.key=actual.keys.data();
    to.values=actual.rows.data();
    to.capacity=to.room=limit;
    to.count=to.size=4;
    std::memset(&actual,0xa7,sizeof(actual));
    std::memset(&reference,0xa7,sizeof(reference));
    U size=0;
    for (U i=0;i<n;++i) {
        auto id=((i%127)*149+571)%1024;
        auto amount=I(i%2?1:-1)*I((fallback?3037000500ULL:123498769ULL)+i*313);
        auto bits=style==0?1u:style==1?0u:style==2?2u:style==3?3u:(id*261u+id/11)%8;
        table[id].words[0x9c/4]=bits;
        source.keys[i]=id;
        source.rows[i]={amount,id,0x91300000+i};
        if ((bits&inc) && !(bits&exc)) {
            reference.keys[size]=id;
            reference.rows[size]=source.rows[i];
            reference.rows[size].amount=I(__int128(amount)*scale/100000);
            ++size;
        }
    }
    auto after=to;
    after.size=after.count=size;
    after.kind=from.kind;
    after.mask=from.mask;
    after.status=from.status;
    return {inc,exc,size,after};
}

void verify(Expected const& old,Storage const& saved) {
    require(!std::memcmp(&to,&old.fields,sizeof(to)));
    require(!std::memcmp(&actual,&reference,sizeof(actual)));
    require(!std::memcmp(&source,&saved,sizeof(source)) && definition_table==table);
}
W fold(W h,W next) {
    return (h^next)*1099511628211ULL;
}
W run(Case p,Expected const& want,U n) {
    W value=0;
    for (U i=0;i<n;++i) {
        copy_parent(&to,&from,p.scale,want.inc,want.exc);
        auto j=to.size?to.size-1:0;
        value+=to.count+actual.keys[j]+W(actual.rows[j].amount);
    }
    U j=want.count?want.count-1:0;
    require(value==n*(want.count+reference.keys[j]+W(reference.rows[j].amount)));
    return value;
}
}
int main(int argc,char** argv) {
    require(argc==2);
    bool check=std::string_view(argv[1])=="check";
    U round=std::strtoul(argv[1],nullptr,10);
    for (U t=0;t<total_cases;++t) {
        U id=((round&1?total_cases-1-t:t)+(round/2)*43)%total_cases;
        auto job=decode(id);
        if (check && job.scale!=100000 && job.style==0 && job.n) {
            auto alternate=prepare(job,true);
            auto model=source;
            run(job,alternate,1);
            verify(alternate,model);
        }
        auto expected=prepare(job);
        auto original=source;
        run(job,expected,1);
        verify(expected,original);
        W label=0;
        for (const auto& row:actual.rows) label=fold(fold(fold(label,W(row.amount)),row.id),row.padding);
        for (U key:actual.keys) label=fold(label,key);
        U reps=check?2:std::max(256u,(65536+std::max(job.n,1u)-1)/std::max(job.n,1u));
        W start=clock_ns();
        W consumed=run(job,expected,reps);
        W ns=clock_ns()-start;
        verify(expected,original);
        std::printf("%u %u %u %ld %u %lu %u %lu %lu\n",id,job.n,job.style,job.scale,
                    expected.count,label,reps,consumed,check?0:ns);
    }
}
