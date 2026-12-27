// Keep the preceding 124 tasks. Add the other live branch using the relocated block.
#define main measure_last
#include "capacity_last.cpp"
#undef main

extern "C" Tick query_dd(const Country *);

static void negative(Word n, Word dist, Word mode) {
    Word expected[32];
    rng = 27144646u ^ (n<<8) ^ dist;
    flags[0x9898] = 32;
    const Word pos = dist==1 ? 0 : n-1;
    records[pos].value = -1;
    for (Word j=0; j<32; ++j) {
        auto &c = countries[j];
        c.ids = ids[j]+(j&3);
        c.capacity = c.size = n;
        c.records = records;
        for (Word i=0; i<n; ++i) c.ids[i] = 0x300+i;
        c.ids[pos] = 0xdd;
        expected[j] = mode==8 ? j&1 : mode-6;
        c.prefix[0x2b14] = std::byte(expected[j]);
    }
    Tick wanted = 0;
    for (Word &j : calls) {
        j = draw()%32;
        if (query_dd(&countries[j]) != expected[j]) std::abort();
        wanted += expected[j];
    }
    const Word batches = n<=33 ? 128 : 32;
    Tick sum = 0, start = now();
    for (Word i=0; i<batches; ++i)
        for (Word j : calls) sum += query_dd(&countries[j]);
    const Tick ns = now()-start;
    if (sum != batches*wanted) std::abort();
    const Tick row[] = {mode,n,dist,batches*1024,sum,ns};
    if (std::fwrite(row,sizeof(row),1,stdout)!=1) std::abort();
}

int main() {
    if (measure_last()) return 1;
    constexpr Word sizes[] = {1,4,337};
    for (Word n : sizes)
        for (Word d=1; d<=(n==1 ? 1u : 2u); ++d)
            for (Word mode=6; mode<=8; ++mode) negative(n,d,mode);
    return std::fflush(stdout)!=0;
}
