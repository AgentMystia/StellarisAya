// The test scaffold's root_a symbol is bound to the unmodified D site or
// its new implementation. No A-site instructions are linked into this run.
#include <cstdint>

using u64 = std::uint64_t;
struct Capture { u64 r, sum, half, flags; };
extern "C" Capture fourth(u64) asm("root_a");

extern "C" int run() {
    u64 count=0;
    for (u64 r=99950;r<100550;++r) {
        for (u64 n=r*r;n<(r+1)*(r+1);++n) {
            // Independent quotient classification from 0 <= n-r^2 <= 2r.
            const u64 tail=n-r*r;
            const u64 sum=2*r+(tail>=r)+(tail==2*r);
            const u64 half=sum/2;
            const u64 flags=half==r ? 0x44 : ((half&15)==0 ? 0x10 : 0);
            const auto value=fourth(n);
            if (value.r!=r) return 2;
            if (value.sum!=sum) return 3;
            if (value.half!=half) return 4;
            if ((value.flags&0x8d5)!=flags) return 5;
            ++count;
        }
    }
    return count==120300000 ? 0 : 1;
}
