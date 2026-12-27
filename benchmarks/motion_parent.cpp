// Isolate the original 0x1c2b850 function and its regular helper path.
// No roots or trigonometric operations are supplied by the fixture.
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <vector>
#include <xmmintrin.h>

using Word=std::uint64_t;
using Input=std::array<Word,25>;
using Output=std::array<Word,10>;
using Point=std::array<unsigned char,30>;
struct Row { Input input; Output output; Word mxcsr; };
struct Group { Word first,size,repeats; };
static_assert(sizeof(Row)==36*8 && sizeof(Group)==3*8);

extern "C" {
    void motion_parent(void *,void *,void *,void *,void *);
    void motion_checked(void *,void *,void *,void *,void *);
    extern unsigned char motion_enabled;
    extern Word motion_period;
    extern Word motion_database;
    extern Word motion_invalid;
}

[[noreturn]] static void fail(const char *reason) {
    std::fprintf(stderr,"parent fixture failed at %s\n",reason);
    std::exit(1);
}

template<class T> static void read_exact(T *data,std::size_t count) {
    if (std::fread(data,sizeof(T),count,stdin)!=count) fail("input record");
}

template<class T> static void write_exact(const T& x) {
    if (std::fwrite(&x,sizeof(x),1,stdout)!=1) fail("output record");
}

template<class T> static void put(unsigned char *p,T value) {
    std::memcpy(p,&value,sizeof(value));
}

template<class T> static T get(const unsigned char *p) {
    T value;
    std::memcpy(&value,p,sizeof(value));
    return value;
}

static void set_point(unsigned char *p,const Word *values) {
    for (unsigned i=0;i<3;++i) put<Word>(p+8*i,values[i]);
    put<std::uint32_t>(p+24,static_cast<std::uint32_t>(values[3]));
    p[28]=static_cast<unsigned char>(values[4]);
    p[29]=static_cast<unsigned char>(values[5]);
}

struct alignas(64) Frame {
    std::array<unsigned char,0x1100> object{};
    std::array<unsigned char,64> point{};
    Word angle{};
    std::array<Word,2> vector{};
    Word factor{};
    std::array<unsigned char,64> db{};
    std::array<Word,2> system{},invalid{};
    Point initial{};
};

using Slot=std::array<Word,2>;
static std::vector<Slot> slots;

static void prepare(Frame& frame,const Input& x) {
    constexpr unsigned offsets[]={0x8d8,0x8e0,0xb10,0xb20,0x1038};
    set_point(frame.object.data()+0xab0,x.data());
    for (unsigned i=0;i<5;++i) put<Word>(frame.object.data()+offsets[i],x[6+i]);
    set_point(frame.initial.data(),x.data()+11);
    put<Word>(frame.db.data()+0x18,reinterpret_cast<Word>(slots.data()));
    put<std::uint32_t>(frame.db.data()+0x20,static_cast<std::uint32_t>(x[22]));
    frame.system[1]=x[23];
    frame.invalid[1]=x[24];
}

template<bool Checked> static inline void call(Frame& f,const Input& x) {
    // These resets and the database/configuration assignments are included
    // symmetrically in every timed iteration.
    std::memcpy(f.point.data()+8,f.initial.data(),f.initial.size());
    f.angle=x[17];
    f.vector={0,0};
    f.factor=x[18];
    motion_enabled=static_cast<unsigned char>(x[19]);
    motion_period=x[20];
    motion_database=x[21]<=1 ? 0 : reinterpret_cast<Word>(f.db.data());
    motion_invalid=reinterpret_cast<Word>(f.invalid.data());
    if (x[21]>=3) {
        const Word index=x[14]&0xffffff;
        slots[index][1]=x[21]==3 ? 0 : reinterpret_cast<Word>(f.system.data());
    }
    if constexpr (Checked)
        motion_checked(f.object.data(),f.point.data(),&f.angle,f.vector.data(),&f.factor);
    else
        motion_parent(f.object.data(),f.point.data(),&f.angle,f.vector.data(),&f.factor);
}

static Output observed(const Frame& f) {
    const auto *p=f.point.data()+8;
    return {get<Word>(p),get<Word>(p+8),get<Word>(p+16),get<std::uint32_t>(p+24),p[28],p[29],
            f.angle,f.vector[0],f.vector[1],f.factor};
}

static Word token(const Output& x) {
    Word sum=0;
    for (auto value:x) sum=sum*131+value;
    return sum;
}

static Word now() {
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)) fail("clock");
    return Word(ts.tv_sec)*1000000000ull+Word(ts.tv_nsec);
}

int main(int argc,char **argv) {
    if (argc!=2) fail("mode");
    const bool verify=std::strcmp(argv[1],"verify")==0;
    if (!verify && std::strcmp(argv[1],"measure")!=0) fail("mode");
    std::array<Word,4> header{};
    read_exact(&header,1);
    auto [magic,n,k,order]=header;
    if (magic!=27144646 || !n || n>65536 || !k || k>512 || order>255) fail("shape");
    std::vector<Row> data(n);
    std::vector<Group> groups(k);
    read_exact(data.data(),n);
    read_exact(groups.data(),k);
    if (std::fgetc(stdin)!=EOF || std::ferror(stdin)) fail("length");
    Word capacity=1;
    for (const auto& row:data) {
        const auto& x=row.input;
        const Word index=x[14]&0xffffff;
        if (x[21]>5 || x[19]>255 || x[22]>0xffffffff || (x[21]>=3 && index>=x[22])
            || (x[21]==2 && index<x[22]) || row.mxcsr!=0x1f80) fail("fixture preconditions");
        if (x[21]>=3 && capacity<=index) capacity=index+1;
    }
    slots.resize(capacity);
    std::vector<Frame> frames(n);
    _mm_setcsr(0x1f80);
    for (std::size_t i=0;i<n;++i) {
        auto& f=frames[i];
        const auto& row=data[i];
        prepare(f,row.input);
        const auto pristine=f;
        call<true>(f,row.input);
        if (observed(f)!=row.output || _mm_getcsr()!=row.mxcsr || f.object!=pristine.object
            || f.db!=pristine.db || f.system!=pristine.system || f.invalid!=pristine.invalid)
            fail("initial answer, registers or object");
        for (std::size_t p=0;p<f.point.size();++p)
            if ((p<8 || p>=38) && f.point[p]!=pristine.point[p]) fail("point boundaries");
        if (verify) write_exact(observed(f));
    }
    for (Word turn=0;turn<k;++turn) {
        const Word g=((order/2)*3+(order%2 ? k-1-turn : turn))%k;
        const auto [begin,size,repeats]=groups[g];
        if (begin>=n || !size || size>n-begin || !repeats || repeats>1000000) fail("work");
        const Word loops=verify ? 1 : repeats;
        const Word start=verify ? 0 : now();
        for (Word round=0;round<loops;++round)
            for (Word i=begin;i<begin+size;++i) call<false>(frames[i],data[i].input);
        const Word ns=verify ? 0 : now()-start;
        Word sum=0;
        for (Word i=begin;i<begin+size;++i) {
            const auto out=observed(frames[i]);
            if (out!=data[i].output) fail("final answer");
            sum+=token(out);
        }
        if (_mm_getcsr()!=0x1f80) fail("floating environment");
        write_exact(std::array<Word,4>{g,loops*size,sum,ns});
    }
    return std::fflush(stdout)!=0;
}
