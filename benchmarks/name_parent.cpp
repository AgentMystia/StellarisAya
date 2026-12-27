// Native comparison of four versions of one complete, preinitialized parent.
// The synthetic table retains lengths and common-prefix counts only.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include "shapes.inc"

namespace {
using RowBytes = std::array<unsigned char,0x230>;
alignas(64) RowBytes objects[row_count], null_row;
void *addresses[row_count];
std::array<unsigned char,0x70> db{};
std::array<unsigned char,0x330> owner{};
std::array<unsigned char,40*4> timed{};
std::string text[row_count];
std::string names[4];
const char *suffix[4]={"nnnnnn","pppp","qqqq","qrrrrrrrrrr"};
uint32_t made, destroyed, queries;
constexpr unsigned tests=12;
static_assert(sizeof(std::string)==32);

template<class V> void set(void *p, size_t at, V value) {
    std::memcpy(static_cast<unsigned char *>(p)+at,&value,sizeof(V));
}

void require(bool value) {
    if (!value) std::abort();
}

unsigned common(const std::string &a, const std::string &b) {
    unsigned n=0;
    while (n<a.size() && n<b.size() && a[n]==b[n]) ++n;
    return n;
}

uint64_t now() {
    timespec ts{};
    require(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)==0);
    return uint64_t(ts.tv_sec)*1000000000ull+ts.tv_nsec;
}
}

extern "C" {
uint8_t lookup(void*,uint32_t,uint32_t);
uint8_t valid(void*);
uint8_t invalid(void*);
extern void *lookup_db, *null_object;
extern char label_prefix[];

uint32_t translate(const unsigned char *p) {
    require(*p < 4);
    return *p;
}
uint32_t key_id(const uint32_t *p) { return *p; }

void begin_label(char *p,const char *initial) {
    auto key=std::construct_at(reinterpret_cast<std::string *>(p+16), initial);
    require(key->size()==21);
    ++made;
}
void append_label(char *p,size_t index) {
    require(index<4);
    auto key=reinterpret_cast<std::string *>(p+16);
    key->append(suffix[index]);
    // Confirm the string layout used by the native loop.
    const char *data=nullptr;
    size_t size=0;
    std::memcpy(&data,p+16,sizeof(data));
    std::memcpy(&size,p+24,sizeof(size));
    require(data==key->data() && size==names[index].size());
    ++queries;
}
void end_label(char *p,const char *data,size_t capacity) {
    auto key=reinterpret_cast<std::string *>(p+16);
    require(key->data()==data && key->capacity()+1==capacity);
    std::destroy_at(key);
    ++destroyed;
}
}

namespace {
using Method=uint8_t(*)(void*);
Method real_methods[3]={nullptr,nullptr,&valid};
Method null_methods[3]={nullptr,nullptr,&invalid};

// All text bytes are synthetic. Match each of the four measured
// comparison lengths even if a row shares a prefix with several keys.
std::string generate(unsigned i) {
    const auto &shape=shapes[i];
    unsigned winner=0;
    for (unsigned k=1;k<4;++k)
        if (shape[k+1]>shape[winner+1]) winner=k;
    const auto n=shape[winner+1];
    std::string s=names[winner].substr(0,n);
    s.resize(shape[0],char(0xf0));
    for (unsigned k=0;k<4;++k) require(common(s,names[k])==shape[k+1]);
    return s;
}

struct Contract { unsigned result, visited; };

Contract prepare(unsigned id) {
    unsigned count = row_count;
    if (id==5) count=1;
    if (id==6) count=0;
    if (id==8) count=7;
    if (id==9) count=2;
    if (id==10) count=33;
    int wanted=-1;
    if (id==1 || id==5 || id==8) wanted=0;
    if (id==2) wanted=3;
    if (id==11) wanted=2;
    int attached=-1;
    for (unsigned i=0;i<count;++i) {
        const unsigned slot = id==3 ? (997*i+383)%row_count : i;
        auto &obj=objects[slot];
        addresses[i]=obj.data();
        text[i]=generate(i);
        auto &s=text[i];
        if (id==4) {
            for (auto &q:names) if (s==q) s.back()='!';
        }
        if (id==5 || (id==8 && (i==0 || i==4))) s=names[0];
        if (id==7 || id==10) {
            s=names[i%4];
            s.back()='!';
        }
        if (wanted>=0 && s==names[wanted]) attached=int(i);
        set(obj.data(),0,real_methods);
        const char *p=s.data();
        if (s.size()<=15) {
            std::memcpy(obj.data()+0x30,p,s.size()+1);
            p=reinterpret_cast<const char *>(obj.data()+0x30);
        }
        set(obj.data(),0x20,p);
        set(obj.data(),0x28,s.size());
        obj[0x71]=uint8_t(id==8 && !i);
    }
    lookup_db=db.data();
    null_object=null_row.data();
    set(null_object,0,null_methods);
    set(db.data(),0x40,addresses);
    set(db.data(),0x48,count);
    set(db.data(),0x4c,count);
    set(owner.data(),0x40+0x290,timed.data());
    set(owner.data(),0x40+0x29c,uint32_t(attached<0 ? 0 : 1));
    if (attached>=0) set(timed.data(),8,addresses[attached]);
    require((attached>=0)==(wanted>=0));
    for (unsigned k=0;k<4;++k) {
        for (unsigned i=0;i<count;++i) {
            if (text[i]!=names[k]) continue;
            if ((id!=8 || i!=0) && int(i)==attached) return {k,k+1};
            break;
        }
    }
    return {4,4};
}
}

int main(int argc, char **argv) {
    if (argc!=2) return 2;
    bool check=std::string_view(argv[1])=="check";
    unsigned round=std::strtoul(argv[1],nullptr,10);
    for (unsigned i=0;i<4;++i) names[i]=std::string(label_prefix)+suffix[i];
    for (unsigned t=0;t<tests;++t) {
        unsigned id=((round&1 ? tests-1-t : t)+round/2*5)%tests;
        auto expected=prepare(id);
        uint32_t reps=(id>=5 && id<=10 && id!=7) ? 8192u : 512u;
        made=destroyed=queries=0;
        for (unsigned i=0;i<16;++i)
            require(lookup(owner.data(),0,13)==expected.result);
        require(made==16*expected.visited && destroyed==made && queries==made);
        if (check) {
            std::printf("%u %u %u\n",id,expected.result,expected.visited);
            continue;
        }
        unsigned total=0;
        const auto begin=now();
        for (unsigned i=0;i<reps;++i) total+=lookup(owner.data(),0,13);
        const auto elapsed=now()-begin;
        require(total==expected.result*reps && made==(reps+16)*expected.visited &&
                destroyed==made && queries==made);
        std::printf("%u %u %u %u %lu\n",id,reps,expected.result,expected.visited,elapsed);
    }
}
