// Local fixture. Code at the original addresses returns four times (1 + first index).
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
using Word = std::uint32_t;
using Tick = std::uint64_t;

struct Country {
    std::byte pad[0x3630];
    Word *ids;
    Word capacity, size;
};
static_assert(offsetof(Country, size) == 0x363c);
extern "C" Word query_dd(const Country *), query_de(const Country *), query_last(const Country *);

constexpr Word counts[] = {0,1,2,4,7,8,15,16,17,30,31,32,33,63,64,65,108,
                           210,238,240,256,266,270,277,283,288,336,337};
constexpr Word keys[] = {0xdd,0xde,0x179};
using Query = Word (*)(const Country *);
constexpr Query queries[] = {query_dd,query_de,query_last};
alignas(4096) static Word ids[32][384];
static Country countries[32];
static std::array<Word, 1024> calls;
static Word rng;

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

static void measure(Word site, Word n, Word dist) {
    Word expected[32];
    rng = 27144646u ^ (n<<8) ^ dist;
    for (Word j=0; j<32; ++j) {
        auto &c = countries[j];
        c.ids = ids[j]+(j&3);
        c.capacity = c.size = n;
        for (Word i=0; i<n; ++i) c.ids[i] = 0x300+i;
        Word pos = n;
        if (dist==1) pos = 0;
        if (dist==2) pos = n-1;
        if (dist==3 && (draw()&1)) pos = draw()%n;
        expected[j] = pos<n ? 4*(pos+1) : 0;
        if (pos<n) {
            c.ids[pos] = keys[site];
            if (dist==3) c.ids[n-1] = keys[site];
        }
    }
    Query query = queries[site];
    Tick wanted = 0;
    for (Word &j : calls) {
        j = draw()%32;
        if (query(&countries[j]) != expected[j]) std::abort();
        wanted += expected[j];
    }
    const Word batches = n<=33 ? 128 : n<=108 ? 64 : 32;
    Tick sum = 0, start = now();
    for (Word i=0; i<batches; ++i)
        for (Word j : calls) sum += query(&countries[j]);
    Tick ns = now()-start;
    if (sum != batches*wanted) std::abort();
    const Tick row[] = {site,n,dist,batches*calls.size(),sum,ns};
    if (std::fwrite(row,sizeof(row),1,stdout)!=1) std::abort();
}

int main() {
    for (Word site=0; site<3; ++site)
        for (Word n : counts)
            for (Word dist=0; dist<(n?4u:1u); ++dist) measure(site,n,dist);
    return std::fflush(stdout)!=0;
}
