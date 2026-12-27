// Stop immediately before the original first POP in each miss epilogue.
// This includes every signed empty-count representative and odd tables.
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <limits>

using W=std::uint64_t;
struct Answer { W value,flags; };
struct Header { W pad[2]; const void *table; std::uint32_t cap; std::int32_t count; };
extern "C" Answer observe(const Header*,W*);

alignas(4096) static std::array<unsigned char,16384> keys;

int main() {
    W cases=0;
    std::memset(keys.data(),0x11,keys.size());
    for(unsigned offset:{0,1,3680,4094,4095}) {
        for(int i=-4;i<=4097;++i) {
            std::int32_t n=i==-4?std::numeric_limits<std::int32_t>::min():i;
            Header h{{},keys.data()+offset,4097,n};
            W restored=~W(0);
            auto a=observe(&h,&restored);
            if(a.value || restored!=std::uint32_t(n) || (a.flags&0x8d5)!=0x44) {
                std::fprintf(stderr,"%d %u %llu %llu %llx\n",n,offset,
                    static_cast<unsigned long long>(a.value),static_cast<unsigned long long>(restored),
                    static_cast<unsigned long long>(a.flags));
                return 3;
            }
            ++cases;
        }
    }
    std::printf("%llu\n",static_cast<unsigned long long>(cases));
}
