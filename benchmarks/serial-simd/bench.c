/* Micro-benchmark harness for the serial-scan shapes.
   It generates the same deterministic inputs for every kernel, checks
   every returned index against a reference loop, and reports per-round
   wall times for paired A/B comparison. No game, asset or save is used. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CASES 4096
#define MAXN 64
#define REPEAT 8

typedef long (*scan_fn)(const uint32_t *, uint32_t, size_t, size_t);
extern long scan_scalar(const uint32_t *, uint32_t, size_t, size_t);
extern long scan_simd(const uint32_t *, uint32_t, size_t, size_t);
extern long scan_simd4(const uint32_t *, uint32_t, size_t, size_t);

static uint32_t data[CASES][MAXN];
static uint32_t keys[CASES];
static size_t lens[CASES];
static long expected[CASES];

static uint64_t nsec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint32_t rng_state = 0x12345678u;
static uint32_t rng(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return rng_state = x;
}

static long reference(const uint32_t *a, uint32_t key, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (a[i] == key) return (long)i;
    return -1;
}

static void gen(int dist) {
    size_t maxlen = (dist == 4 || dist == 6) ? 16 : (dist == 5 || dist == 7) ? 32 : MAXN;
    for (int i = 0; i < CASES; i++) {
        size_t n = 8 + (rng() % (maxlen - 7));
        lens[i] = n;
        for (size_t j = 0; j < n; j++) data[i][j] = rng();
        long pos;
        switch (dist) {
        case 0: case 6: case 7:
            pos = (long)(rng() % n); break;           /* uniform */
        case 1: pos = (long)(rng() % (n < 4 ? n : 4)); break; /* early */
        case 2: pos = (long)n - 1 - (long)(rng() % (n < 4 ? n : 4)); break; /* late */
        case 4: case 5:
            /* Half lane 0, half uniform: a pessimistic early-heavy mix. */
            if (rng() & 1) pos = 0; else pos = (long)(rng() % n);
            break;
        default: pos = -1; break;                     /* miss */
        }
        if (pos >= 0) {
            keys[i] = rng();
            data[i][pos] = keys[i];
        } else {
            keys[i] = rng();
        }
        expected[i] = reference(data[i], keys[i], n);
    }
}

static uint64_t run(scan_fn fn, long *checksum) {
    uint64_t sum = 0;
    uint64_t start = nsec();
    for (int r = 0; r < REPEAT; r++)
        for (int i = 0; i < CASES; i++)
            sum += (uint64_t)fn(data[i], keys[i], 0, lens[i]);
    uint64_t stop = nsec();
    *checksum = (long)sum;
    return stop - start;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: bench CPU ROUNDS\n");
        return 2;
    }
    int cpu = atoi(argv[1]);
    int rounds = atoi(argv[2]);
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        perror("sched_setaffinity");
        return 1;
    }
    scan_fn fns[3] = {scan_scalar, scan_simd, scan_simd4};
    const char *names[3] = {"scalar", "simd", "simd4"};
    for (int dist = 0; dist < 8; dist++) {
        rng_state = 0x12345678u + (uint32_t)dist * 0x9e3779b9u;
        gen(dist);
        long check[3];
        for (int i = 0; i < 3; i++) {
            check[i] = 0;
            (void)run(fns[i], &check[i]);
            for (int c = 0; c < CASES; c++) {
                long got = fns[i](data[c], keys[c], 0, lens[c]);
                if (got != expected[c]) {
                    fprintf(stderr, "mismatch dist=%d fn=%s case=%d got=%ld want=%ld\n",
                            dist, names[i], c, got, expected[c]);
                    return 1;
                }
            }
            if (check[i] != check[0]) {
                fprintf(stderr, "checksum mismatch dist=%d fn=%s %ld vs %ld\n",
                        dist, names[i], check[i], check[0]);
                return 1;
            }
        }
        for (int r = 0; r < rounds; r++) {
            int order[6] = {0, 1, 2, 2, 1, 0};
            if (r & 1) {
                order[0] = 2; order[1] = 1; order[2] = 0;
                order[3] = 0; order[4] = 1; order[5] = 2;
            }
            for (int k = 0; k < 6; k++) {
                int i = order[k];
                long checksum;
                uint64_t t = run(fns[i], &checksum);
                if (checksum != check[0]) {
                    fprintf(stderr, "round checksum mismatch\n");
                    return 1;
                }
                printf("%d %d %s %ld %llu\n", dist, r, names[i], checksum,
                       (unsigned long long)t);
            }
        }
    }
    return 0;
}
