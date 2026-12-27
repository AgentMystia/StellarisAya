/* Replay each original query in order, without reproducing storage names.
   No system library or scheduler call occurs between predicates. */
#include <stdint.h>
#include <stddef.h>

#if COUNTRY
#include "flag_country.h"
#else
typedef struct {
    uint64_t reserved[0x2a0/8];
    const unsigned char *table;
    uint32_t capacity, count;
} Game;
_Static_assert(offsetof(Game,table)==0x2a0 && offsetof(Game,count)==0x2ac, "game");
extern Game *game_pointer;
static Game game;
#define ACTIVE_SCOPE ((void *)0)
#define CURRENT (game_pointer==&game)
#endif
typedef struct {
    uintptr_t *vtable;
    unsigned char reserved[0x210-8];
    uint16_t literal;
    unsigned char tail[0x230-0x212];
    uint64_t expression;
} Trigger;

typedef struct {
    uint16_t key;
    uint32_t expected;
} Query;
typedef struct {
    const unsigned char *table;
    uint32_t offset, count;
    const Query *queries;
    size_t calls;
} Span;
typedef struct {
    const Span *p;
    size_t count, calls;
    uint64_t answer;
} Series;

_Static_assert(offsetof(Trigger,literal)==0x210 && offsetof(Trigger,expression)==0x230, "trigger");
extern uint32_t predicate(Trigger *, void *);
extern void *get_table(void);
static Trigger trigger;
static uintptr_t slots[33];
static volatile uint64_t output;
#include "recorded.inc"

static long syscall_3(long nr,long a,long b,long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(nr),"D"(a),"S"(b),"d"(c)
                      : "rcx","r11","memory");
    return result;
}

static void fail(void) {
    syscall_3(60,2,0,0);
    __builtin_unreachable();
}

static uint64_t time_ns(void) {
#if CHECK_ONLY
    return 0;
#else
    long t[2];
    if (syscall_3(228,3,(long)t,0)) fail();
    return (uint64_t)t[0]*1000000000+t[1];
#endif
}

static void publish(const Span *s) {
    game.table=s->table;
    game.capacity=game.count=s->count;
}

__attribute__((noinline)) static uint64_t batch(const Series *s) {
    uint64_t sum=0;
    for (size_t k=0;k<s->count;++k) {
        const Span *p=s->p+k;
        publish(p);
        for (size_t j=0;j<p->calls;++j) {
            trigger.literal=p->queries[j].key;
            sum+=predicate(&trigger,ACTIVE_SCOPE);
        }
    }
    return sum;
}

static void trial(size_t index) {
    const Series *s=&series[index];
    size_t calls=0;
    if (!s->count || !s->calls) fail();
    for (size_t k=0;k<s->count;++k) {
        const Span *p=s->p+k;
        publish(p);
        if (((uintptr_t)p->table&4095)!=p->offset || !p->calls) fail();
        for (size_t j=0;j<p->calls;++j) {
            trigger.literal=p->queries[j].key;
            if (predicate(&trigger,ACTIVE_SCOPE)!=p->queries[j].expected) fail();
            ++calls;
        }
    }
    if (calls!=s->calls || batch(s)!=s->answer) fail();
    const size_t loops=CHECK_ONLY ? 1 : (QUERIES+s->calls-1)/s->calls;
    uint64_t total=0;
    uint64_t start=time_ns();
    for (size_t n=0;n<loops;++n) total+=batch(s);
    uint64_t elapsed=time_ns()-start;
    output=total;
    const Span *end=s->p+s->count-1;
    if (total!=s->answer*loops || !CURRENT || game.table!=end->table ||
        game.count!=end->count || game.capacity!=end->count || trigger.expression) fail();
    uint64_t row[6]={index,s->count,calls,s->answer,calls*loops,elapsed};
    if (syscall_3(1,1,(long)row,sizeof row)!=(long)sizeof row) fail();
}

int run(void) {
    slots[32]=(uintptr_t)get_table;
    trigger.vtable=slots;
#if COUNTRY
    initialize_country();
    for (int i=0;i<6;++i) {
        unsigned match=prepare_country(i);
        trigger.literal=0x25a1;
        if (predicate(&trigger,ACTIVE_SCOPE)!=match) fail();
        trigger.literal=0xf8e6;
        if (predicate(&trigger,ACTIVE_SCOPE)!=1-match) fail();
    }
    prepare_country(5);
#else
    game_pointer=&game;
#endif
    for (size_t i=0;i<sizeof(series)/sizeof(series[0]);++i) trial(i);
    return 0;
}
