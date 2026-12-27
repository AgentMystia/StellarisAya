// Synthetic data only. scope_call is the entire function under test.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include "slots.h"

using U = std::uint64_t;
using I = std::uint32_t;
using Bytes = unsigned char;
template <std::size_t N> struct alignas(8) Block {
    Bytes x[N]{};
    template <class T> void set(std::size_t off,T value) {
        if (off+sizeof(T)>N) std::abort();
        std::memcpy(x+off,&value,sizeof(T));
    }
};
using Arg=Block<40>;
using Object=Block<144>;
using Method=U(*)(const Object*);
extern "C" U scope_call(const Arg*);
extern "C" Bytes scope_slots[];

static constexpr I sentinel=0xffffffffu;
static constexpr U special=U(1)<<32;
static constexpr U tag=U(1)<<21;
static constexpr std::array<U,8> types{1,2,4,8,64,128,1024,4194304};
static constexpr std::array<I,8> ids{1,sentinel,0,1,0x01000001u,2,3,sentinel};
static constexpr std::array<unsigned,8> methods{2,4,11,4,12,2,2,2};
static constexpr unsigned groups=88,full=262144;
struct Input { U type; I id; bool cached; };
struct Outcome { U value; Object* receiver; unsigned method; };
struct Entry { U unused; Object *object; };
static Object cached,registry,other;
static Block<64> database,inner;
static Block<0x550> outer;
static std::array<Entry,3> entries{{{0,nullptr},{0,&registry},{0,nullptr}}};
static std::array<Method,16> vtable{};
static std::array<Arg,512> input{};
static std::array<Outcome,512> expected{};
static const Object* actual;
static unsigned selected,calls;
static_assert(sizeof(Arg)==40 && sizeof(Entry)==16 && sizeof(Method)==8);

template <unsigned Slot,bool Trace> static U method(const Object* receiver) {
    if constexpr (Trace) {
        actual=receiver;
        selected=Slot;
        ++calls;
    }
    return U(receiver->x[128])*256+Slot;
}

template <bool Trace> static void methods_for_calls() {
    vtable[2]=method<2,Trace>;
    vtable[4]=method<4,Trace>;
    vtable[11]=method<11,Trace>;
    vtable[12]=method<12,Trace>;
}

static void install() {
    unsigned i=0;
    for (Object *p:{&cached,&registry,&other}) {
        p->set(0,vtable.data());
        for (auto off:{8,24,32,48}) p->set(off,I(1));
        p->x[128]=++i;
    }
    database.set(24,entries.data());
    database.set(32,I(entries.size()));
    outer.set(0x548,&inner);
    inner.set(8,I(0x11223344));
    for (auto offset:db_slots) {
        auto p=&database;
        std::memcpy(scope_slots+offset,&p,8);
    }
    for (auto offset:fallback_slots) {
        auto p=&other;
        std::memcpy(scope_slots+offset,&p,8);
    }
    auto p=&outer;
    std::memcpy(scope_slots+root_slot,&p,8);
    const I compare=0x11223355;
    std::memcpy(scope_slots+id_slot,&compare,4);
}

static Outcome model(Input a) {
    if (!a.cached && a.id==sentinel && a.type!=special && a.type!=tag)
        return {0,nullptr,0};
    if (a.type==tag)
        return {a.id==sentinel ? 0xffffff01u:0xffffff00u,nullptr,0};
    if (a.type==special)
        return {0x11223301u,nullptr,0};
    for (unsigned t=0;t<types.size();++t) {
        if (a.type==types[t]) {
            Object* p=a.cached?&cached:a.id==1?&registry:&other;
            return {(p==&cached?256u:p==&registry?512u:768u)+methods[t],p,methods[t]};
        }
    }
    return {0,nullptr,0};
}

static constexpr Input fixed(unsigned n) {
    if (n<64) return {types[n/8],ids[n%8],n%8<3};
    constexpr std::array<Input,12> boundary{{
        {tag,sentinel,false},{tag,1,false},{tag,sentinel,true},
        {special,sentinel,false},{special,1,false},{special,sentinel,true},
        {0,1,false},{3,1,true},{1023,1,false},{1025,1,false},
        {U(1)<<63,1,false},{~U(0),1,true}
    }};
    return boundary[n-64];
}

static unsigned generate(unsigned n) {
    const unsigned width=n<76?32:512;
    std::array<unsigned,512> pos;
    I rng=27144646;
    for (unsigned i=0;i<width;++i) pos[i]=i;
    if (n>=76 && (n-76)%3==1)
        for (unsigned i=width-1;i>0;--i) {
            rng=1664525u*rng+1013904223u;
            std::swap(pos[i],pos[(rng>>4)%(i+1)]);
        }
    for (unsigned j=0;j<width;++j) {
        unsigned test=n;
        if (n>=76) {
            const auto family=(n-76)/3;
            constexpr std::array<unsigned,4> sizes{2,2,8,76};
            const auto size=sizes[family];
            const auto code=((n-76)%3==2)?j*size/width:pos[j]%size;
            switch (family) {
                case 0:test=16+(code?7:3);break;
                case 1:test=16+(code?0:3);break;
                case 2:test=8*code+3;break;
                default:test=code;
            }
        }
        auto a=fixed(test);
        auto &cell=input[j];
        cell.set(8,a.type);
        cell.set(16,a.id);
        cell.set(28,a.cached?&cached:nullptr);
        expected[j]=model(a);
    }
    return width;
}

static U verify(unsigned n,unsigned width) {
    methods_for_calls<true>();
    U result=0;
    for (unsigned i=0;i<width;++i) {
        calls=selected=0;
        actual=nullptr;
        U value=scope_call(&input[i]);
        auto p=expected[i];
        if (p.value!=value || actual!=p.receiver || p.method!=selected ||
            calls!=unsigned(p.receiver!=nullptr)) {
            std::fprintf(stderr,"unexpected case %u item %u answer %llx/%llx call %u/%u count %u\n",
                         n,i,(unsigned long long)value,(unsigned long long)p.value,selected,p.method,calls);
            std::exit(4);
        }
        result+=value;
    }
    methods_for_calls<false>();
    return result;
}

[[gnu::noinline]] static U run(unsigned width,unsigned passes) {
    U value=0;
    for (unsigned i=0;i<passes;++i)
        for (unsigned j=0;j<width;++j)
            value+=scope_call(&input[j]);
    return value;
}

static U ns() {
    timespec t{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)!=0) std::abort();
    return U(t.tv_sec)*1000000000ull+t.tv_nsec;
}

int main(int argc,char** argv) {
    if (argc!=2) return 1;
    auto k=unsigned(std::strtoul(argv[1],nullptr,10));
    if (k>=12 && k!=255) return 2;
    install();
    for (unsigned step=0;step<groups;++step) {
        const unsigned n=k==255 ? step:((k/2)*13+(k%2 ? groups-1-step:step))%groups;
        const unsigned width=generate(n);
        const U once=verify(n,width);
        if (run(width,32)!=once*32) return 5;
        const unsigned rounds=full/width;
        const U start=k==255?0:ns();
        const U result=run(width,rounds);
        const U elapsed=k==255?0:ns()-start;
        if (result!=rounds*once) return 6;
        std::printf("%u %llu %llu\n",n,(unsigned long long)result,(unsigned long long)elapsed);
    }
}
