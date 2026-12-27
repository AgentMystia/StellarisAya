// Standalone mathematical certificate. No timers or external data.
#include "root_seed.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

using namespace aya::root_seed;
constexpr u64 limit = u64{1} << 63;
constexpr u64 word = u64{1} << 32;
constexpr u64 max_t = 3037000500;

static_assert(solve(8) == Result{2, 6, 3});
static_assert(solve(12) == Result{3, 7, 3});
static_assert(solve(15) == Result{3, 8, 4});
static_assert(solve(16) == Result{4, 8, 4});
static_assert(solve(limit - 1) == Result{3037000499, 6074000999, 3037000499});

namespace {
void require(bool ok, const char* claim, u64 m) {
    if (!ok) {
        std::cerr << claim << " failed at " << m << '\n';
        std::exit(1);
    }
}

void terminal(u64 n, Result value) {
    const auto [r, s, z] = value;
    require(r > 0 && r < max_t && r * r <= n && n - r * r <= 2 * r,
            "integer root bounds", n);
    require(s == r + n / r && z == (s >> 1), "terminal states", n);
}

constexpr u64 distance(u64 a, u64 b) {
    return a > b ? a - b : b - a;
}

struct Audit {
    u64 intervals = 0;
    u64 next = 9;

    void interval(u64 lo, u64 hi) {
        require(lo == next && lo <= hi && hi <= limit, "partition", lo);
        next = hi + 1;
        ++intervals;
        // Leading-zero count and normalized high bits are constant on
        // this entire interval, so the rounded seed is one integer y.
        const unsigned l = std::countl_zero(lo);
        require(static_cast<unsigned>(std::countl_zero(hi)) == l &&
                    ((lo << l) >> 46) == ((hi << l) >> 46),
                "normalization", lo);
        const u64 y = seed(lo);
        require(y == seed(hi) && y < word && (hi >> 32) < y,
                "unsigned 64/32 division", lo);

        // (y - sqrt(m))^2 < y iff (m - y^2 - y)^2 < 4*y^3.
        // d bounds the absolute difference for ALL m, not just sampled
        // points. bound > d/(2*y) and bound^2 <= y imply the strict test.
        const u64 center = y * y + y;
        const u64 d = std::max(distance(lo, center), distance(hi, center));
        const u64 bound = d / (2 * y) + 1;
        require(bound < word && bound * bound <= y, "rounded interval error", lo);
        terminal(lo - 1, solve(lo - 1));
        terminal(hi - 1, solve(hi - 1));
    }
};
}  // namespace

int main() {
    Audit audit;
    // Short inputs produce sparse normalized words. Longer inputs form
    // contiguous intervals of 2^(exponent-17) integers per word.
    constexpr u64 first = u64{1} << 17;
    for (u64 m = 9; m < first; ++m)
        audit.interval(m, m);
    for (unsigned exponent = 17; exponent <= 62; ++exponent) {
        const u64 step = u64{1} << (exponent - 17);
        for (u64 v = first; v < 2 * first; ++v)
            audit.interval(v * step, (v + 1) * step - 1);
    }
    audit.interval(limit, limit);
    require(audit.next == limit + 1, "coverage", audit.next);

    // Exercise the finish contract even when a particular t is not
    // returned by this seed for the given n.
    for (u64 t : {u64{3}, u64{4}, u64{257}, word / 2, max_t - 1, max_t}) {
        const u64 square = t * t;
        for (u64 n : {square - t, square - t + 1, square - 2, square - 1,
                      square, square + t - 1, square + t, square + 2 * t - 1}) {
            if (8 <= n && n < limit) {
                terminal(n, finish(n, t));
                terminal(n, solve(n));
            }
        }
    }
    std::cout << audit.intervals << ' ' << (audit.next - 9) << '\n';
}
