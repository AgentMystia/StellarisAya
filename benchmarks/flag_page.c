/* Freestanding full literal-key predicate fixture. The getter itself
   loads the game pointer from the same relative address as in the ELF. */
#include <stdint.h>
#include <stddef.h>
#include "cases.inc"

enum { N=1024, KEY=0x1200 };
typedef struct {
    unsigned char reserved[0x2a0];
    uint16_t *table;
    uint32_t capacity, count;
} Game;
typedef struct {
    uintptr_t *vtable;
    unsigned char reserved[0x210-8];
    uint16_t literal;
    unsigned char tail[0x230-0x212];
    uint64_t expression;
} Trigger;
_Static_assert(offsetof(Game,count)==0x2ac, "game");
_Static_assert(offsetof(Trigger,literal)==0x210 && offsetof(Trigger,expression)==0x230, "trigger");
extern uint32_t predicate(Trigger *, void *);
extern void *get_table(void);
extern Game *game_pointer;

static Game game;
static Trigger trigger;
static uintptr_t slots[33];
static uint16_t words[4096] __attribute__((aligned(4096)));
static uint16_t queries[N];
static uint32_t expected[N];
static volatile uint64_t output;

static long system3(long number, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result)
                      : "a"(number), "D"(a), "S"(b), "d"(c)
                      : "rcx", "r11", "memory");
    return result;
}

static void fail(void) {
    system3(60, 2, 0, 0);
    __builtin_unreachable();
}

static uint64_t now(void) {
#if CHECK_ONLY
    return 0;
#else
    long t[2];
    if (system3(228,3,(long)t,0)!=0) fail();
    return (uint64_t)t[0]*1000000000+t[1];
#endif
}

static uint32_t draw(uint32_t *rng) {
    uint32_t n=*rng;
    n^=n<<13;
    n^=n>>17;
    n^=n<<5;
    return *rng=n;
}

static uint64_t prepare(uint32_t off, uint32_t count, unsigned distribution) {
    uint32_t rng=27144646u^(count<<8)^distribution;
    game.table=words+off/2;
    if (((uintptr_t)game.table & 4095)!=off || game.table+count>words+4096) fail();
    game.count=game.capacity=count;
    for (uint32_t i=0;i<count;++i) game.table[i]=KEY+i;
    uint64_t sum=0;
    for (unsigned i=0;i<N;++i) {
        uint32_t j=count;
        if (count) {
            if (distribution==0) j=0;
            else if (distribution==1) j=count-1;
            else if (distribution==3 && (draw(&rng)&1u)) j=draw(&rng)%count;
        }
        queries[i]=KEY+j;
        expected[i]=(j==count) ? 0 : (j&~255u)|1u;
        sum+=expected[i];
    }
    return sum;
}

__attribute__((noinline)) static uint64_t batch(void) {
    uint64_t sum=0;
    for (unsigned i=0;i<N;++i) {
        trigger.literal=queries[i];
        sum+=predicate(&trigger,0);
    }
    return sum;
}

static void trial(uint32_t off,uint32_t n,unsigned which) {
    uint64_t wanted=prepare(off,n,which);
    for (unsigned i=0;i<N;++i) {
        trigger.literal=queries[i];
        if (predicate(&trigger,0)!=expected[i]) fail();
    }
    if (batch()!=wanted) fail();
    uint64_t total=0;
    uint64_t before=now();
    const unsigned repeat=CHECK_ONLY ? 1u : WORK;
    for (unsigned j=0;j<repeat;++j) total+=batch();
    uint64_t elapsed=now()-before;
    output=total;
    if (total!=wanted*repeat || trigger.expression || game.count!=n ||
        game.capacity!=n || game.table!=words+off/2 || game_pointer!=&game) fail();
    for (unsigned j=0;j<n;++j) if (game.table[j]!=KEY+j) fail();
    uint64_t row[6]={off,n,which,wanted,repeat*N,elapsed};
    if (system3(1,1,(long)row,sizeof row)!=(long)sizeof row) fail();
}

int run(void) {
    slots[32]=(uintptr_t)get_table;
    trigger.vtable=slots;
    game_pointer=&game;
    for (unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);++i)
        for (unsigned k=0;k<sizeof(offsets)/sizeof(offsets[0]);++k)
            for (unsigned j=0;j<4;++j) trial(offsets[k],lengths[i],j);
    return 0;
}
