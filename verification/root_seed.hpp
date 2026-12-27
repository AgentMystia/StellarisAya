#pragma once

#include <bit>
#include <cstdint>

// Exact terminal values for 8 <= n < 2^63. All operands are unsigned.
// See docs/root-seed.zh-CN.md for the bin certificate and the error bound.
namespace aya::root_seed {
using u64 = std::uint64_t;

struct Result {
    u64 r;
    u64 s;
    u64 z;
    constexpr bool operator==(const Result&) const = default;
};

// Precondition: 9 <= m <= 2^63. The high 18 bits index no memory.
[[nodiscard]] constexpr u64 seed(u64 m) noexcept {
    const unsigned l = std::countl_zero(m);
    const u64 v = (m << l) >> 46;
    const u64 u = 277658 - v;
    const u64 w = (u * u) >> 16;
    const u64 p = 91913705 * (v + 279458) - w * (6133157 + w + (w << 2));
    const u64 a = (l & 1u) ? 32768 : 46341;
    return (p * a) >> (29 + (l >> 1));
}

// Precondition: t*t - t <= n < t*t + 2*t, with 2 <= t <= 3037000500.
[[nodiscard]] constexpr Result finish(u64 n, u64 t) noexcept {
    const u64 square = t * t;
    const u64 r = t - (n < square);
    const u64 z = t - (n + 1 < square);
    const u64 s = t + z + (n >= square + t);
    return {r, s, z};
}

// The single division has a 64-bit dividend and a 32-bit divisor and
// quotient. The instruction selected by a C++ compiler is a separate issue.
[[nodiscard]] constexpr Result solve(u64 n) noexcept {
    const u64 m = n + 1;
    const u64 y = seed(m);
    const u64 t = (y + m / y) >> 1;
    return finish(n, t);
}
}  // namespace aya::root_seed
