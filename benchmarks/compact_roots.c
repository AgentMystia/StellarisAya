/* Freestanding single-threaded harness. Each of the three wrappers jumps
   to native bytes at the original RVA and returns RSI before TEST RSI,RSI. */
#include <stdint.h>

typedef uint64_t Word;
typedef struct {
    uint32_t start, count, repeats;
} Case;
#include "cases.inc"

extern Word root_a(Word);
extern Word root_b(Word);
extern Word root_c(Word);

static long sys3(long number, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result)
                      : "a"(number), "D"(a), "S"(b), "d"(c)
                      : "rcx", "r11", "memory", "cc");
    return result;
}

static void fail(void) {
    sys3(60, 2, 0, 0);
    __builtin_unreachable();
}

static Word now(void) {
    long t[2];
    /* Linux x86-64 clock_gettime, CLOCK_THREAD_CPUTIME_ID. */
    if (sys3(228, 3, (long)t, 0)) fail();
    return (Word)t[0] * 1000000000 + t[1];
}

/* Keep the same direct CALL at every turn of a site's inner loop. */
#define TIME_SITE(function)                                                   \
    do {                                                                      \
        for (unsigned j = 0; j < row.repeats; ++j)                            \
            for (unsigned i = row.start; i < end; ++i)                        \
                sum += function(values[i]);                                   \
    } while (0)

int run(void) {
    const unsigned distributions = sizeof(cases) / sizeof(cases[0]);
    const unsigned tasks = distributions * 3;
    unsigned char round;
    if (sys3(0, 0, (long)&round, 1) != 1 || (round != 255 && round >= 8)) fail();
    const unsigned check_only = round == 255;
    for (unsigned step = 0; step != tasks; ++step) {
        const unsigned task = check_only ? step :
            ((round/2) * 7U + (round % 2 ? tasks-1-step : step)) % tasks;
        const unsigned site = task % 3;
        const unsigned dataset = task / 3;
        const Case row = cases[dataset];
        const unsigned end = row.start + row.count;
        /* One warm pass over the complete sequence, checking each answer. */
        Word expected = 0;
        for (unsigned i = row.start; i < end; ++i) {
            const Word n = values[i];
            const Word actual = site == 0 ? root_a(n) : site == 1 ? root_b(n) : root_c(n);
            if (actual != answers[i]) fail();
            expected += actual;
        }
        Word sum = expected;
        Word calls = row.count;
        Word elapsed = 0;
        if (!check_only) {
            sum = 0;
            const Word start = now();
            switch (site) {
                case 0: TIME_SITE(root_a); break;
                case 1: TIME_SITE(root_b); break;
                case 2: TIME_SITE(root_c); break;
                default: fail();
            }
            elapsed = now()-start;
            calls *= row.repeats;
            if (!elapsed || sum != expected * row.repeats) fail();
        }
        Word observation[] = {site, dataset, calls, sum, elapsed};
        if (sys3(1, 1, (long)observation, sizeof(observation)) != sizeof(observation)) fail();
    }
    return 0;
}
