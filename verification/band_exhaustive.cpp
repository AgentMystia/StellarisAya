// Full domain of the band. Directly run each of the three compiled loops.
// Use a square interval as the specification, never a rounded seed or a
// second invocation of the implementation under test.
#include <cstdint>
using u64 = std::uint64_t;
struct Result { u64 r, sum, half, flags; };
static_assert(sizeof(Result) == 32);

extern "C" Result root_a(u64);
extern "C" Result root_b(u64);
extern "C" Result root_c(u64);

static unsigned mismatch(Result actual, u64 r, u64 sum) {
    const u64 half = sum / 2;
    // CMP half,r. On these inputs the difference is exactly 0 or 1.
    // A difference of one may still borrow from bit four (e.g. 16-15).
    const u64 flags = half == r ? 0x44 : (half & 15) < (r & 15) ? 0x10 : 0;
    return (actual.r != r) | ((actual.sum != sum) << 1) |
           ((actual.half != half) << 2) | (((actual.flags & 0x8d5) != flags) << 3);
}

extern "C" int run() {
    u64 entries = 0;
    for (u64 r = 99950; r != 100550; ++r) {
        const u64 first = r*r, next = (r+1)*(r+1);
        for (u64 n = first; n != next; ++n) {
            const u64 sum = r + n/r;
            if (const unsigned v = mismatch(root_a(n),r,sum)) return 16 + v;
            if (const unsigned v = mismatch(root_b(n),r,sum)) return 32 + v;
            if (const unsigned v = mismatch(root_c(n),r,sum)) return 48 + v;
            ++entries;
        }
    }
    return entries == 120300000 ? 0 : 1;
}
