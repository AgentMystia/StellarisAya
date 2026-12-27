// The original preloaded trigger wrapper and a parent AND call.
// Profile lifetime adapters validate order without allocating a game object.
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

using Object=std::array<unsigned char,0x230>;
extern "C" {
    uint8_t wrapper(const Object*,const Object*);
    uint8_t all(const Object*,const Object*);
    uint8_t boolean_body(const Object*,const Object*);
    uint8_t type_body(const Object*,const Object*);
    uint8_t validator(const Object*,const Object*);
    uint64_t zero_mask(const Object*,const Object*);
    extern unsigned char profiling;
}

namespace {
using Table=std::array<uintptr_t,26>;
Table boolean_table{},type_table{}, synthetic_table{};
Object parent{},scope{},truth{},falsity{},matched{},invalid{};
alignas(16) unsigned char region[0x48]{};
uint32_t phase=0, calls=0;
constexpr size_t width=32;
std::array<const Object*,width> list{};

void check(bool condition) {
    if (!condition) std::abort();
}

template<typename T>
void put(Object &obj,size_t n,T v) {
    std::memcpy(obj.data()+n,&v,sizeof(v));
}

uint64_t now() {
    timespec t{};
    check(!clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t));
    return uint64_t(t.tv_sec)*1000000000ull+t.tv_nsec;
}

uint8_t check_flag(const Object *obj,const Object *s) {
    check(s==&scope);
    return (*obj)[0x18];
}
}

extern "C" {
void *profile_label(uint32_t name) {
    check(name==17 && !phase);
    phase=1;
    return &scope;
}
void *profile_memory(uint32_t bytes) {
    check(bytes==0x48 && phase==1);
    phase=2;
    return region;
}
void profile_begin(void *ptr,const void *name,uint32_t a,uint32_t b) {
    check(ptr==region && name==&scope && !a && !b && phase==2);
    phase=3;
}
void profile_end(void *ptr) {
    check(ptr==region && phase==3);
    phase=4;
}
void profile_release(void *ptr) {
    check(ptr==region && phase==4);
    phase=0;
    ++calls;
}
}

int main(int argc,char **argv) {
    if (argc!=2) return 2;
    const bool verify=std::strcmp(argv[1],"check")==0;
    const unsigned round=std::strtoul(argv[1],nullptr,10);
    for (auto p:{&boolean_table,&type_table,&synthetic_table}) {
        (*p)[2]=reinterpret_cast<uintptr_t>(wrapper);
        (*p)[4]=reinterpret_cast<uintptr_t>(p==&type_table ? type_body : boolean_body);
        (*p)[15]=reinterpret_cast<uintptr_t>(zero_mask);
        (*p)[24]=reinterpret_cast<uintptr_t>(p==&synthetic_table ? check_flag : validator);
    }
    for (auto p:{&truth,&falsity,&matched,&invalid}) {
        auto &v=(p==&invalid ? synthetic_table : p==&matched ? type_table : boolean_table);
        put(*p,0,v.data());
        put(*p,0x30,uint32_t(17));
    }
    put(scope,8,uint64_t(0x42));
    put(matched,0x218,uint64_t(0x42));
    truth[0x210]=invalid[0x210]=1;
    put(parent,0x78,list.data());
    put(parent,0x84,uint32_t(width));
    const Object *set[]={&truth,&falsity,&matched,&invalid};
    constexpr unsigned tasks=11;
    for (unsigned n=0;n<tasks;++n) {
        unsigned id=((round&1 ? tasks-1-n : n)+(round/2)*3)%tasks;
        bool multi=id>=8;
        bool prof=id==4 || id==5 || id==10;
        unsigned stop=id==9 ? 8 : width;
        for (unsigned i=0;i<width;++i)
            list[i]=(id==9 && i+1==stop) ? &falsity : i&1 ? &truth : &matched;
        unsigned count=multi ? 131072/stop : 131072;
        auto invoke=[&](unsigned i) {
            profiling=static_cast<unsigned char>(id==6 ? i&1 : prof);
            if (multi) return all(&parent,&scope);
            const auto index=id==4 ? 0 : id==5 ? 3 : id==6 ? 2 : id==7 ? i%4 : id;
            return wrapper(set[index],&scope);
        };
        calls=0;
        for (unsigned i=0;i<64;++i) {
            auto expect=id==7 ? ((i&1)==0) : id!=1 && id!=3 && id!=5 && id!=9;
            check(invoke(i)==static_cast<uint8_t>(expect) && !phase);
        }
        check(calls==(prof ? 64*(multi ? stop : 1) : id==6 ? 32 : 0));
        if (verify) continue;
        calls=0;
        unsigned sum=0;
        auto start=now();
        for (unsigned i=0;i<count;++i) sum+=invoke(i);
        auto ns=now()-start;
        check(!phase && calls==(prof ? 131072 : id==6 ? 65536 : 0));
        check(sum==(id==7 ? count/2 : id==1 || id==3 || id==5 || id==9 ? 0 : count));
        std::printf("%u %u %u %u %lu\n",id,count,sum,calls,ns);
    }
}
