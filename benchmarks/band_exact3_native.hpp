// A monotonically increasing square partition, independent of the fixed-point estimator.
#include <cstdint>
using Word = std::uint64_t;
struct Out { Word root, sum, half, flags; };
extern "C" Out root_a(Word);
extern "C" Out root_b(Word);
extern "C" Out root_c(Word);

constexpr Word start = 3ull << 32;
constexpr Word stop  = 4ull << 32;
constexpr Word first_root = 113511, last_root = 131071;
static_assert(first_root*first_root <= start && (first_root+1)*(first_root+1) > start);
static_assert(last_root*last_root < stop && (last_root+1)*(last_root+1) == stop);

static bool matches(Out out, Word r, Word sum) {
    const Word flags = sum/2 == r ? 0x44 : (r & 15) == 15 ? 0x10 : 0;
    return out.root == r && out.sum == sum && out.half == sum/2 && (out.flags & 0x8d5) == flags;
}

// Print only a failed input to the controlling process. The exit status identifies the site.
static int failure(Word n, int site) {
    char text[24];
    char *end = text + sizeof(text);
    char *p = end;
    *--p = '\n';
    do {
        *--p = '0' + n%10;
        n /= 10;
    } while (n);
    *--p = '=';
    *--p = 'n';
    Word written;
    asm volatile("syscall" : "=a"(written) : "a"(1), "D"(2), "S"(p), "d"(end-p)
                 : "rcx", "r11", "memory");
    return site;
}
