// Linux 27144646, 0x1076110. The caller still constructs the exact key,
// checks the first result's disabled byte, resolves the null object and
// checks the ship. The range here only implements find-first by name.
#include <cstddef>
#include <cstdint>
#include <emmintrin.h>

namespace {
using Byte = unsigned char;
template<class T>
inline T load(const Byte* p) noexcept {
    T x;
    __builtin_memcpy(&x, p, sizeof x);
    return x;
}

inline bool equal(const Byte* a, const Byte* b, std::size_t size) noexcept {
    while (size >= 8) {
        if (load<std::uint64_t>(a) != load<std::uint64_t>(b)) return false;
        a += 8;
        b += 8;
        size -= 8;
    }
    for (std::size_t i = 0; i != size; ++i)
        if (a[i] != b[i]) return false;
    return true;
}

// Only a pointer present in the ship's timed modifier list can satisfy the
// original 0x1a3d020 membership test. Confirm membership before dereferencing.
// Skip a block only if none of its eight low halves match. Collisions resume
// the full-width search from the beginning of that block.
inline bool registered(const Byte* table, std::size_t count, const Byte* member) noexcept {
    // Objects allocated successively often have increasing addresses. Probe
    // by address for a cheap *positive* witness. The registry is NOT sorted.
    // Never conclude absence from a probe, dereference a guessed address,
    // or use the probe for selecting which duplicate name wins.
    if (count >= 64) {
        std::size_t lo = 0, hi = count;
        while (lo < hi) {
            const auto mid = (lo + hi) / 2;
            const auto* p = load<const Byte*>(table + mid*8);
            if (p == member) return true;
            if (reinterpret_cast<std::uintptr_t>(p) < reinterpret_cast<std::uintptr_t>(member))
                lo = mid + 1;
            else
                hi = mid;
        }
    }
    const auto needle = _mm_set1_epi64x(reinterpret_cast<std::intptr_t>(member));
    std::size_t i = 0;
    while (i + 8 <= count) {
        const auto* p = table + 8*i;
        auto a = _mm_cmpeq_epi32(load<__m128i>(p), needle);
        auto b = _mm_cmpeq_epi32(load<__m128i>(p+16), needle);
        auto c = _mm_cmpeq_epi32(load<__m128i>(p+32), needle);
        auto d = _mm_cmpeq_epi32(load<__m128i>(p+48), needle);
        auto any = _mm_or_si128(_mm_or_si128(a,b), _mm_or_si128(c,d));
        if ((_mm_movemask_ps(_mm_castsi128_ps(any)) & 5) != 0) break;
        i += 8;
    }
    for (;i<count;++i)
        if (load<const Byte*>(table + i*8) == member) return true;
    return false;
}
}

// Lengths are byte counts. A prefix match with different lengths fails the
// original signed length-difference test, even when that difference saturates.
// There is no cache across game states or across individual lookups.
extern "C" const Byte* first_named(const Byte* table, std::uint32_t count,
                                   const Byte* key, std::size_t size, const Byte* owner) noexcept {
    // 0x1a3d020 tests pointers at +8 in the 40-byte timed rows. A possible
    // winner must belong to that list and have the requested byte length.
    // Negative filter only. Keep the ordered lookup on any possible hit,
    // including a duplicate name or a disabled first entry.
    const auto attached = load<std::uint32_t>(owner + 0x29c);
    if (!attached) return nullptr;
    if (attached <= 4) {
        const auto* row = load<const Byte*>(owner + 0x290);
        for (std::uint32_t n = 0; ; ++n) {
            if (n == attached) return nullptr;
            const auto* member = load<const Byte*>(row + 40 * n + 8);
            if (member && registered(table, count, member) &&
                load<std::size_t>(member + 0x28) == size)
                break;
        }
    }
    // Issue several independent pointer loads per loop. Test lengths in
    // table order and stop on a possible match, including an empty key.
    std::size_t i = 0;
    while (i < count) {
        const Byte* object;
        while (i + 4 <= count) {
            object = load<const Byte*>(table + i * 8);
            if (load<std::size_t>(object + 0x28) == size) goto compare;
            object = load<const Byte*>(table + i * 8 + 8);
            if (load<std::size_t>(object + 0x28) == size) { ++i; goto compare; }
            object = load<const Byte*>(table + i * 8 + 16);
            if (load<std::size_t>(object + 0x28) == size) { i += 2; goto compare; }
            object = load<const Byte*>(table + i * 8 + 24);
            if (load<std::size_t>(object + 0x28) == size) { i += 3; goto compare; }
            i += 4;
        }
        if (i == count) break;
        object = load<const Byte*>(table + i * 8);
        if (load<std::size_t>(object + 0x28) != size) { ++i; continue; }
compare:
        if (!size || equal(load<const Byte*>(object + 0x20),key,size)) return object;
        ++i;
    }
    return nullptr;
}
