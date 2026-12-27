// The real entry does all field reads and indirect calls. Only the returned
// signed amounts, modes and object layouts are synthetic.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>

using Tick = std::uint64_t;
using Value = std::int64_t;
using Code = std::int32_t;
using Word = std::uint32_t;

struct Item;
using Getter = Value (*)(const Item *);
struct Item {
    Getter *methods;
    Value value;
    std::byte unused[0x68];
    Item **children;
};
struct Condition {
    std::byte prefix[0x6c];
    Code code;
    std::byte middle[0x50];
    Item *item;
    Value reserved;
    Value operand;
    unsigned char tag;
};
static_assert(offsetof(Item,children)==0x78 && offsetof(Condition,code)==0x6c);
static_assert(offsetof(Condition,item)==0xc0 && offsetof(Condition,operand)==0xd0 && offsetof(Condition,tag)==0xd8);
extern "C" unsigned char evaluate(const Condition *);

static Value get(const Item *item) { return item->value; }
static Getter methods[28];
static Item items[64], *slots[64];
static Condition queries[64];
static Word order[1024],rng;

static Word draw() {
    rng ^= rng<<13;
    rng ^= rng>>17;
    rng ^= rng<<5;
    return rng;
}

static Tick now() {
#ifdef DRY
    static Tick stamp;
    return ++stamp;
#else
    timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)) std::abort();
    return Tick(t.tv_sec)*1000000000 + t.tv_nsec;
#endif
}

static bool result(Code op,Value x,Value y) {
    switch (op) {
    case 1: return x==y;
    case 467: return x>y;
    case 468: return x<y;
    case 971: return x>=y;
    case 972: return x<=y;
    case 1063: return x!=y;
    default: return false;
    }
}

static void run(Word kind) {
    constexpr Code ops[] = {1,467,468,971,972,1063,-1,970,973,std::numeric_limits<Code>::max()};
    rng = 27144646u;
    Word expected[64];
    for (Word i=0; i<64; ++i) {
        auto &q = queries[i];
        auto &item = items[i];
        Word selection = draw();
        q.code = kind<10 ? ops[kind] : kind==10 ? ops[selection%6] :
                 kind==11 ? ops[3+selection%3] : 969+Code(selection%5);
        auto &x = item.value;
        auto &y = q.operand;
        x = Value(draw())-0x80000000LL;
        y = i%3 ? Value(draw())-0x80000000LL : x;
        if (i==1) x = std::numeric_limits<Value>::min();
        if (i==2) y = std::numeric_limits<Value>::max();
        if (kind>=13) { x &= 1; y &= 1; }
        item.methods = methods;
        slots[i] = &item;
        item.children = &slots[i];
        q.item = kind==15 ? nullptr : &item;
        q.tag = kind==13 ? 1 : kind==14 ? 2 : 0;
        expected[i] = kind==15 ? 0 : kind==14 ? Word(x) : kind==13 ? x==y : result(q.code,x,y);
    }
    Tick single = 0;
    for (Word &index : order) {
        index = draw()%64;
        if (evaluate(&queries[index])!=expected[index]) std::abort();
        single += expected[index];
    }
    Tick sum = 0, begin = now();
    for (Word i=0; i<512; ++i)
        for (Word index : order) sum += evaluate(&queries[index]);
    Tick ns = now()-begin;
    if (sum!=512*single) std::abort();
    const Tick row[] = {kind,524288,sum,ns};
    if (std::fwrite(row,sizeof(row),1,stdout)!=1) std::abort();
}

int main() {
    methods[2] = methods[27] = get;
    for (Word kind=0; kind<16; ++kind) run(kind);
    return std::fflush(stdout)!=0;
}
