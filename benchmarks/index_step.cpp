// Original getter entry and return, including the type check and lookups.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include "getters.h"

using Byte=unsigned char;
using Id=std::uint32_t;
using U=std::uint64_t;
template <std::size_t N> struct alignas(8) Data {
    Byte raw[N]{};
    template <class T> void set(std::size_t off,T value) {
        if (off+sizeof(T)>N) std::abort();
        std::memcpy(raw+off,&value,sizeof(T));
    }
};
using Object=Data<64>;
using Param=Data<40>;
using Func=const Object*(*)(const Param*);
struct Entry { U padding; const Object* value; };

extern "C" const Object* read_0(const Param*);
extern "C" const Object* read_1(const Param*);
extern "C" const Object* read_2(const Param*);
extern "C" const Object* read_3(const Param*);
extern "C" Byte storage[];
static constexpr std::array<Func,4> read_slot{read_0,read_1,read_2,read_3};
static constexpr Id size=65536,base=0x35000000;
static constexpr unsigned width=512,rounds=1024,total=75;
static std::array<Object,size> objects;
static std::array<Entry,size> rows;
static std::array<Object,4> fallback;
static Data<64> db;
static std::array<Param,width> args;
static std::array<unsigned,width> getters;
static_assert(sizeof(Entry)==16 && sizeof(Param)==40 && sizeof(void*)==8);

static void init() {
    db.set(24,rows.data());
    db.set(32,size);
    for(Id k=0;k<size;++k) {
        rows[k].value=k==77?nullptr:&objects[k];
        for(auto off:field_offset) objects[k].set(off,base+k);
    }
    for(unsigned i=0;i<4;++i) {
        auto ptr=&fallback[i];
        std::memcpy(storage+empty_slot[i],&ptr,8);
    }
}

static Id step(Id& x) {
    x=x*1664525u+1013904223u;
    return x>>8;
}

static U setup(unsigned label) {
    unsigned group=label/15,kind=label%15;
    for(unsigned i=0;i<4;++i) {
        auto ptr=kind==2?nullptr:&db;
        std::memcpy(storage+table_slot[i],&ptr,8);
    }
    Id types=27144646,indices=9281,mixed=462;
    U sum=0;
    for (unsigned j=0;j<width;++j) {
        const unsigned k=group==4?step(types)%4:group;
        getters[j]=k;
        auto t=scope_type[k];
        auto q=kind;
        if (kind==12) q=j%2?0:7;
        if (kind==13) q=j%2?4:7;
        if (kind==14) {
            constexpr unsigned subset[]={0,1,3,4,5,6,7,8,9,10,11};
            q=subset[step(mixed)%11];
        }
        const Object* cached=q<2 ? &objects[1]:nullptr;
        Id low=1;
        if (q==7) low=2*j+2;
        if (q==8) low=14*j+2;
        if (q==9) low=126*j+2;
        if (q==10) low=step(indices)&0xfffe;
        if (q==3) low=size;
        if (q==5) low=77;
        Id id=base+low;
        if (q==4) id^=0x01000000;
        if (q==1 || q==11) t+=1;
        args[j].set(8,U(t));
        args[j].set(16,id);
        args[j].set(28,cached);
        auto out=read_slot[k](&args[j]);
        auto wanted=(q==0 || (q>=6 && q<=10))?&objects[low]:&fallback[k];
        if(out!=wanted) {
            std::fprintf(stderr,"wrong destination group %u task %u index %u\n",k,q,j);
            std::abort();
        }
        sum+=U(out);
    }
    return sum;
}

template <unsigned group> [[gnu::noinline]] static U run(unsigned count) {
    U sum=0;
    for(unsigned i=0;i<count;++i) {
        for(unsigned j=0;j<width;++j) {
            if constexpr (group==4) sum+=U(read_slot[getters[j]](&args[j]));
            else sum+=U(read_slot[group](&args[j]));
        }
    }
    return sum;
}

static U ns() {
    timespec t{};
    if(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)!=0) std::abort();
    return U(t.tv_sec)*1000000000ull+t.tv_nsec;
}

int main(int argc,char** argv) {
    if(argc!=2) return 1;
    auto k=unsigned(std::strtoul(argv[1],nullptr,10));
    if(k!=255 && k>=12) return 2;
    init();
    constexpr std::array calls{run<0>,run<1>,run<2>,run<3>,run<4>};
    for(unsigned i=0;i<total;++i) {
        const unsigned n=k==255?i:((k/2)*11+(k%2?total-1-i:i))%total;
        const auto want=setup(n);
        auto func=calls[n/15];
        if(func(32)!=want*32) return 3;
        const U first=k==255?0:ns();
        auto answer=func(rounds);
        const U elapsed=k==255?0:ns()-first;
        if(answer!=want*rounds) return 4;
        // Keep only an address-independent result across private lab builds.
        auto relative=answer-U(&objects[0])*rounds*width;
        std::printf("%u %llu %llu\n",n,(unsigned long long)relative,(unsigned long long)elapsed);
    }
}
