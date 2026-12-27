// Exhaust the reachable quarter wave and four separate full periods.
#include <bit>
#include <cstdint>
#include <cstdio>

using U = std::uint64_t;
using S = std::int64_t;
extern "C" S quarter_wave(const S *);
extern "C" S sine_word(const S *);
extern "C" S cosine_word(const S *);

constexpr U period = 628319, quarter = 157080, sign = U{1} << 63;
constexpr U wrap = (sign%period)*2 % period;
static_assert(wrap == 622949);

static S term(S x) {
    S p = x*x/100000;
    p = p*x/100000;
    const S cube = p;
    p = p*x/100000;
    p = p*x/100000;
    return x - cube/6 + p/120;
}

static S folded(U residue) {
    const bool negative = residue > 314159;
    U piece = residue - (negative ? 314159 : 0);
    if (piece > quarter) piece = 314160-piece;
    return negative ? -term(piece) : term(piece);
}

int main() {
    for (S x = 0; x <= S(quarter); ++x) {
        if (quarter_wave(&x) != term(x)) {
            std::fprintf(stderr, "quarter input %lld\n", static_cast<long long>(x));
            return 1;
        }
    }
    struct Window { U bits, initial; };
    constexpr Window windows[] = {
        {0, 0}, {U{0}-period, 0}, {sign, period-sign%period}, {sign-period, sign%period}
    };
    U count = 0, wrapped = 0;
    for (auto window : windows) {
        U phase = window.initial;
        for (U i = 0; i < period; ++i) {
            const U bits = window.bits+i;
            const S arg = std::bit_cast<S>(bits);
            const bool crossing = bits >= sign-quarter && bits < sign;
            const U next = (phase+quarter+period-(crossing ? wrap : 0)) % period;
            if (sine_word(&arg) != folded(phase) || cosine_word(&arg) != folded(next)) {
                std::fprintf(stderr, "angle input %lld\n", static_cast<long long>(arg));
                return 2;
            }
            if (++phase == period) phase = 0;
            ++count;
            wrapped += crossing;
        }
    }
    return count == 4*period && wrapped == quarter ? 0 : 3;
}
