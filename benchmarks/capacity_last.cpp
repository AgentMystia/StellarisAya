// Synthetic countries and amounts. The query reads the original definition flag.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>

using Word = std::uint32_t;
using Tick = std::uint64_t;
using Amount = std::int64_t;
struct Record { Amount value, unused; };
struct Country {
    std::byte prefix[0x3630];
    Word *ids;
    Word capacity, size;
    std::byte reserved[0x18];
    Record *records;
};
static_assert(offsetof(Country, size)==0x363c && offsetof(Country,records)==0x3658);
extern "C" Tick query_last(const Country *);

constexpr Word counts[] = {0,1,2,4,7,8,15,16,17,30,31,32,33,63,64,65,108,
                           210,238,240,256,266,270,277,283,288,336,337};
constexpr Amount amounts[] = {0, std::numeric_limits<Amount>::min(), 100000, 100001,
                              std::numeric_limits<Amount>::max(), -1};
alignas(4096) static volatile unsigned char flags[0x103d9] __attribute__((section(".test_table")));
alignas(4096) static Word ids[32][384];
static Country countries[32];
static Record records[384];
static Word calls[1024], rng;

static Word draw() {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

static Tick now() {
#ifdef DRY
    static Tick stamp;
    return ++stamp;
#else
    timespec value;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value)) std::abort();
    return Tick(value.tv_sec)*1000000000 + value.tv_nsec;
#endif
}

static void measure(Word n, Word dist, Word mode) {
    Tick expected[32];
    rng = 27144646u ^ (n<<8) ^ dist;
    flags[0x103d8] = mode==5 ? 0 : 32;
    for (Word i=0; i<n; ++i) records[i].value = mode ? amounts[mode] : Amount(4*(i+1));
    for (Word j=0; j<32; ++j) {
        auto &c = countries[j];
        c.ids = ids[j]+(j&3);
        c.capacity = c.size = n;
        c.records = records;
        for (Word i=0; i<n; ++i) c.ids[i] = 0x300+i;
        Word pos = n;
        if (dist==1) pos = 0;
        if (dist==2) pos = n-1;
        if (dist==3 && (draw()&1)) pos = draw()%n;
        expected[j] = 0;
        if (pos<n) {
            c.ids[pos] = 0x179;
            if (dist==3) c.ids[n-1] = 0x179;
            Amount v = records[pos].value;
            if (mode!=5) v = v<0 ? 0 : v>100000 ? 100000 : v;
            expected[j] = Tick(v);
        }
    }
    Tick wanted = 0;
    for (Word &j : calls) {
        j = draw()%32;
        if (query_last(&countries[j]) != expected[j]) std::abort();
        wanted += expected[j];
    }
    const Word batches = n<=33 ? 128 : n<=108 ? 64 : 32;
    Tick sum = 0, start = now();
    for (Word i=0; i<batches; ++i)
        for (Word j : calls) sum += query_last(&countries[j]);
    const Tick ns = now()-start;
    if (sum != batches*wanted) std::abort();
    const Tick row[] = {mode,n,dist,batches*1024,sum,ns};
    if (std::fwrite(row,sizeof(row),1,stdout)!=1) std::abort();
}

int main() {
    if (reinterpret_cast<std::uintptr_t>(flags)!=0x6110000) std::abort();
    for (Word n : counts)
        for (Word dist=0; dist<(n?4u:1u); ++dist) measure(n,dist,0);
    constexpr Word extra[] = {1,4,337};
    for (Word n : extra)
        for (Word i=1; i<=5; ++i) measure(n,1,i);
    return std::fflush(stdout)!=0;
}
