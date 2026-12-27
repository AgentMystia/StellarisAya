/* Offline, freestanding 27144646 parent fixture. The only replaced callee
   on the selected economy paths is the row's virtual condition at +0x18.
   The capacity fragment returns the clamped modifier before recursion. */
#include <stdint.h>
#include <stddef.h>
#include "cases.inc"

enum { N = 1024, TABLES = 32, KEY = 0x300, ABSENT = 0x25f, FIXED = 0xde };

typedef struct {
    uint64_t reserved[2];
    uint32_t *ids;
    uint32_t capacity, size;
    uint64_t unused[3];
    int64_t (*records)[2];
} Modifier;
typedef struct { unsigned char skip[0x3620]; Modifier modifiers; } Country;
typedef struct {
    unsigned char skip[0x48];
    uint32_t *keys;
    uint64_t unused;
    uintptr_t *vtable;
    unsigned char pad[0x120 - 0x60];
    uint32_t resource[2];
} Row;
typedef struct { unsigned char skip[0x110]; Row *table; } Owner;

_Static_assert(offsetof(Modifier, size) == 0x1c && offsetof(Modifier, records) == 0x38, "modifier");
_Static_assert(offsetof(Row, vtable) == 0x58 && sizeof(Row) == 0x128, "row");

extern unsigned char category(Owner *, uint32_t *, Modifier *, int, void *, void *, long, long);
extern unsigned char resource(Owner *, uint32_t *, Modifier *, int, void *, int, long);
extern uint64_t capacity(Country *);
extern uintptr_t definitions;

static Row rows[N];
static Owner owner;
static Country countries[TABLES];
static uint32_t ids[TABLES][MAX_COUNT + 16], keys[N][2];
static int64_t records[MAX_COUNT + 1][2];
static uint8_t flags[(KEY + MAX_COUNT + 16) * 0xb0];
static unsigned char answer;
static uintptr_t vtable[4];
static uint64_t resource_index[2];
static uint64_t calls;
static volatile uint64_t sink;
static uint32_t rng;
static uint32_t table[N], expected[N];

static long sys3(long number, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result)
                      : "a"(number), "D"(a), "S"(b), "d"(c)
                      : "rcx", "r11", "memory");
    return result;
}

static void fail(void) {
    sys3(60, 2, 0, 0);
    __builtin_unreachable();
}

static uint64_t now(void) {
    long t[2];
    if (sys3(228, 3, (long)t, 0) != 0) fail();  /* CLOCK_THREAD_CPUTIME_ID */
    return (uint64_t)t[0] * 1000000000 + t[1];
}

static unsigned char condition(void *self, void *arg) {
    if (*(uintptr_t **)self != vtable || arg != &answer) fail();
    ++calls;
    return answer;
}

static uint32_t draw(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

/* All keys except FIXED live in a synthetic contiguous range. Duplicate
   matches have different records, so the expected value detects a late hit. */
static uint32_t position(uint32_t n, int distribution) {
    if (!n || distribution == 0) return n;
    if (distribution == 1) return 0;
    if (distribution == 2) return n - 1;
    return (draw() & 1) ? draw() % n : n;
}

static uint64_t prepare(int parent, int distribution, uint32_t n, uint32_t *wanted_calls) {
    uint32_t first[TABLES];
    rng = 27144646U ^ (n << 8) ^ (uint32_t)distribution;
    owner.table = rows;
    vtable[3] = (uintptr_t)condition;
    definitions = (uintptr_t)flags;
    answer = 1;
    for (uint32_t j = 0; j != n; ++j) records[j][0] = j + 1;
    for (uint32_t k = 0; k != TABLES; ++k) {
        Modifier *m = &countries[k].modifiers;
        m->ids = ids[k] + (k & 3);
        m->records = records;
        m->size = m->capacity = n;
        for (uint32_t j = 0; j != n; ++j) m->ids[j] = KEY + j;
        first[k] = position(n, distribution);
        if (parent == 2 && first[k] < n) {
            m->ids[first[k]] = FIXED;
            if (distribution == 3) m->ids[n - 1] = FIXED;
        }
    }
    uint64_t sum = 0;
    *wanted_calls = 0;
    for (int i = 0; i < N; ++i) {
        uint32_t k = table[i] = draw() % TABLES;
        uint32_t index = parent == 2 ? first[k] : position(n, distribution);
        uint32_t key = KEY + index;
        rows[i].keys = keys[i];
        rows[i].vtable = vtable;
        keys[i][0] = rows[i].resource[0] = key;
        if (parent == 2) expected[i] = index < n ? index + 1 : 0;
        else {
            expected[i] = index < n ? key + 0x10000 : ABSENT;
            *wanted_calls += (index < n);
        }
        sum += expected[i];
    }
    return sum;
}

static inline uint32_t query(int parent, int i) {
    Country *country = &countries[table[i]];
    if (parent == 2) return (uint32_t)capacity(country);
    uint32_t out = ~0U;
    unsigned char valid = parent == 0
        ? category(&owner, &out, &country->modifiers, i, &answer, resource_index, 0, 0)
        : resource(&owner, &out, &country->modifiers, i, &answer, 0, 0);
    return out + ((uint32_t)valid << 16);
}

/* Check the negative, excessive and zero amount paths, plus a rejected
   callback, before measuring a trace. Never time diagnostic logging. */
static void guards(int parent) {
    uint32_t ignored;
    prepare(parent, 1, 4, &ignored);
    int key = parent == 2 ? FIXED : KEY;
    flags[key * 0xb0 + 0xa8] = 0x20;
    records[0][0] = -1;
    calls = 0;
    if (query(parent, 0) != (parent == 2 ? 0U : ABSENT) || calls) fail();
    records[0][0] = 100001;
    if (query(parent, 0) != (parent == 2 ? 100000U : KEY + 0x10000U)) fail();
    if (parent != 2) {
        if (calls != 1) fail();
        answer = 0;
        if (query(parent, 0) != ABSENT || calls != 2) fail();
        records[0][0] = 0;
        if (query(parent, 0) != ABSENT || calls != 2) fail();
    }
    flags[key * 0xb0 + 0xa8] = 0;
}

int run(void) {
    for (int p = 0; p < 3; ++p) {
        guards(p);
        for (uint32_t j = 0; j < sizeof(lengths) / sizeof(lengths[0]); ++j) {
            uint32_t n = lengths[j];
            for (int d = 0; d < 4; ++d) {
                uint32_t count;
                uint64_t total = prepare(p, d, n, &count);
                calls = 0;
                for (int i = 0; i < N; ++i)
                    if (query(p, i) != expected[i]) fail();
                if (calls != count) fail();
                uint32_t factor = (d == 1 || n < 16) ? 16 : n;
                uint32_t reps = 1 + WORK / factor;
                calls = 0;
                uint64_t sum = 0;
                uint64_t start = now();
                for (uint32_t k = 0; k < reps; ++k)
                    for (int i = 0; i < N; ++i) sum += query(p, i);
                uint64_t elapsed = now() - start;
                sink = sum;
                if (sum != total * reps || calls != (uint64_t)count * reps) fail();
                uint64_t result[] = {(unsigned)p, (unsigned)d, n, N * reps, sum, calls, elapsed};
                if (sys3(1, 1, (long)result, sizeof(result)) != sizeof(result)) fail();
            }
        }
    }
    return 0;
}
