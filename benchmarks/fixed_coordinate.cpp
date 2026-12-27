#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>
using W=std::uint64_t;
using S=std::int64_t;

static constexpr unsigned size=4096;
static constexpr unsigned calls=1U<<21;
static constexpr S limit=std::numeric_limits<S>::max();
alignas(4096) static std::array<S,size> source;
extern "C" S* fixed_value(S*,const S*);

static W now() {
    timespec stamp{};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&stamp)) std::exit(1);
    return W(stamp.tv_sec)*1000000000+stamp.tv_nsec;
}

static W initialize(unsigned group) {
    W sum=0;
    for (S i=0;i<size;++i) {
        S x=0;
        switch (group) {
            case 0: break;
            case 1: x=i-size/2; break;
            case 2: x=(i/2-size/4)*100000+((i&1)?1:-1); break;
            case 3: x=(i&1)?limit-i/2:-limit-1+i/2; break;
            case 4: x=std::bit_cast<S>((W(i)+1)*0x9e3779b97f4a7c15ULL); break;
            default: std::abort();
        }
        source[i]=x;
        sum=std::rotl(sum,11)+W(x);
    }
    return sum;
}

template<bool feed,bool verify>
[[gnu::noinline]] static W visit() {
    W state=0;
    W sum=0;
    for(unsigned i=0;i<calls;++i) {
        S x=source[i&(size-1)];
        if constexpr(feed) x=std::bit_cast<S>(W(x)^state);
        S a=x;
        S b;
        S *dest=feed?&a:&b;
        S *ret=fixed_value(dest,&a);
        state=static_cast<W>(*ret);
        if constexpr(verify) {
            S expected=static_cast<S>((__int128(x)*32768)/100000);
            if (ret!=dest || *dest!=expected || (!feed && a!=x)) std::exit(2);
        }
        sum=std::rotl(sum,3)+state;
    }
    return sum;
}

template<bool feed> static void trial(bool verify,W input) {
    W elapsed=0,result;
    if (verify) result=visit<feed,true>();
    else {
        W prior=visit<feed,false>();
        W start=now();
        result=visit<feed,false>();
        elapsed=now()-start;
        if (prior!=result || !elapsed) std::exit(3);
    }
    std::printf("%u %llu %llu %llu\n",calls,static_cast<unsigned long long>(input),
        static_cast<unsigned long long>(result),static_cast<unsigned long long>(elapsed));
}

int main(int argc,char**) {
    if (argc!=1 && argc!=2) return 4;
    for(unsigned group=0;group<5;++group) {
        W input=initialize(group);
        trial<false>(argc==2,input);
        trial<true>(argc==2,input);
    }
    return 0;
}
