// All square and terminal-comparison boundaries for 1 <= n >> 32 < 8.
#include <cstdint>
using Word = std::uint64_t;
struct Out { Word root, sum, half, flags; };
extern "C" Out root_a(Word);
extern "C" Out root_b(Word);
extern "C" Out root_c(Word);

static bool matches(Out out, Word n, Word r) {
    const Word sum = r + n/r;
    const Word cmp = sum/2 == r ? 0x44 : (r & 15) == 15 ? 0x10 : 0;
    return out.root == r && out.sum == sum && out.half == sum/2 && (out.flags & 0x8d5) == cmp;
}

extern "C" int run() {
    constexpr Word start = 1ull<<32, stop = 8ull<<32;
    Word counts[8]{};
    Word previous = start-1;
    for (Word r = 65536; r <= 185363; ++r) {
        const Word sq = r*r, last = sq + 2*r;
        const Word points[] = {sq, sq+1, sq+r-1, sq+r, sq+r+1, last-1, last < stop ? last : stop-1};
        for (Word n : points) {
            if (n >= stop) continue;
            if (n <= previous || n < sq || n > last) return 1;
            if (!matches(root_a(n), n, r)) return 2;
            if (!matches(root_b(n), n, r)) return 3;
            if (!matches(root_c(n), n, r)) return 4;
            previous = n;
            ++counts[n >> 32];
        }
    }
    constexpr Word expected[] = {0, 190020, 145810, 122922, 108295, 97909, 90034, 83805};
    for (unsigned i=0; i<8; ++i)
        if (counts[i] != expected[i]) return 5;
    return previous == stop-1 ? 0 : 6;
}
