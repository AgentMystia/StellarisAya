#include "band_exact3_native.hpp"

extern "C" int run() {
    // Compare the actual A-site instructions at every integer. Keep only counters.
    Word next = start, bins = 0, nroot = 0, plus_one = 0, plus_two = 0;
    for (Word r = first_root; r <= last_root; ++r) {
        const Word sq = r*r, end = (r+1)*(r+1);
        if (next != (sq < start ? start : sq) || end > stop) return failure(next, 5);
        for (; next < end; ++next) {
            const Word k = next-sq;
            const Word sum = 2*r + (k >= r) + (k >= 2*r);
            if (!matches(root_a(next), r, sum)) return failure(next, 1);
            bins += (next & 4095) == 4095;
            nroot += k < r;
            plus_one += r <= k && k < 2*r;
            plus_two += k == 2*r;
        }
    }
    return next == stop && bins == (1u << 20) && nroot+plus_one+plus_two == stop-start
           && nroot == 2147438740 && plus_one == 2147510995 && plus_two == 17561 ? 0 : 6;
}
