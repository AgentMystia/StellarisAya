#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

using U = std::uint64_t;
using S = std::int64_t;
using Target = S (*)(const S *);
struct State {
    U reg[16], flags;
};
static_assert(sizeof(State) == 136);
extern "C" S stock(const S *);
extern "C" S trial(const S *);
extern "C" void observe(const S *, Target, State *);

// Retain no process addresses or per-value data. A difference reports the
// exact signed input, and a number for the differing register or flag group.
[[noreturn]] static void mismatch(S x, int field) {
    std::fprintf(stderr,"angle %lld field %d\n", static_cast<long long>(x), field);
    std::exit(3);
}

static void test(S x) {
    State a{}, b{};
    observe(&x, stock, &a);
    observe(&x, trial, &b);
    for (int i=0; i<16; ++i) if (a.reg[i]!=b.reg[i]) mismatch(x, i);
    if (a.flags != b.flags) mismatch(x, 16);
    if (a.reg[7] != a.reg[13] || a.reg[1] != 0x22 || a.reg[14] != 0x33)
        mismatch(x, 17);
    if (0<=x && x<=157080) {
        const S q=x*x/100000, c=q*x/100000, d=c*x/100000, e=d*x/100000;
        const U left=x-c/6, right=e/120, y=left+right;
        const U expected = ((std::popcount(unsigned(y&255))&1) ? 0 : 4)
                         | ((left^right^y)&16) | (y==0 ? 64 : 0);
        if (a.reg[0]!=y || a.reg[2]!=left || a.reg[4]!=y || a.reg[5]!=U(q*x) ||
            a.reg[8]!=U(x) || a.reg[9]!=U(c) || (a.flags & 0x8d5)!=expected) mismatch(x,18);
    }
}

int main() {
    constexpr U max_square=303700049999999ull;
    constexpr S last=17426991;
    static_assert(last*last<=max_square && (last+1)*(last+1)>max_square);
    U count=0;
    for (S x=-last; x<=last; ++x) {
        test(x);
        ++count;
    }
    if (count!=U(2*last+1)) return 1;
    // Add both neighboring signed intervals, guard boundaries, and the
    // two's complement wrap at INT64_MIN without signed overflow.
    constexpr U points[] = {U(last), U(0)-last, 3037000499, U(0)-3037000499, U{1}<<63};
    for (U z : points)
        for (S d=-512; d<=512; ++d) test(std::bit_cast<S>(z+U(d)));
    U seed=27144646;
    for (int i=0; i<65536; ++i) {
        seed=seed*6364136223846793005ull+1442695040888963407ull;
        test(std::bit_cast<S>(seed));
        test(S(last+1+(seed%(3037000499-last))));
        test(-S(last+1+(seed%(3037000499-last))));
    }
    std::printf("%llu %u %u\n",static_cast<unsigned long long>(count),5u*1025u,3u*65536u);
}
