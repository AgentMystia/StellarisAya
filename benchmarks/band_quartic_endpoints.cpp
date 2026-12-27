// Independent exact integer intervals. The input table is generated here.
#include <cstdint>
using Word = std::uint64_t;
struct Result { Word root, sum, half, flags; };
static_assert(sizeof(Result) == 32);

extern "C" Result root_a(Word);
extern "C" Result root_b(Word);
extern "C" Result root_c(Word);

static constexpr Word begin = 2ull << 32, end = 3ull << 32;

static unsigned check(Result actual, Word n, Word r) {
    const Word sum = r + n / r;
    const Word half = sum >> 1;
    const Word bits = half == r ? 0x44 : (r & 15) == 15 ? 0x10 : 0;
    return (actual.root != r) | ((actual.sum != sum) << 1)
         | ((actual.half != half) << 2) | (((actual.flags & 0x8d5) != bits) << 3);
}

extern "C" int run() {
    Word visits = 0, cursor = begin;
    for (Word r = 92681; r <= 113511; ++r) {
        const Word square = r * r, last = square + 2 * r;
        const Word lo = begin > square ? begin : square;
        const Word hi = last < end ? last : end-1;
        if (lo != cursor || lo > hi) return 1;
        const Word points[] = {lo, square+1, square+r-1, square+r, square+r+1, last-1, hi};
        Word previous = 0;
        for (Word n : points) {
            if (n < lo || n > hi) continue;
            if (previous >= n) return 2;
            if (const auto mask = check(root_a(n), n, r)) return 16 + mask;
            if (const auto mask = check(root_b(n), n, r)) return 32 + mask;
            if (const auto mask = check(root_c(n), n, r)) return 48 + mask;
            previous = n;
            ++visits;
        }
        cursor = hi+1;
    }
    return cursor == end && visits == 145812 ? 0 : 3;
}
