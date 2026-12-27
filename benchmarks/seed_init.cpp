// A full CTOR, reseed, leaf and alternating caller benchmark.
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>

using U = std::uint32_t;
using Total = std::uint64_t;
struct State { U counter, stream; };
static_assert(sizeof(State)==8);
extern "C" void original_init(State*, U);
extern "C" void original_set(State*, U);
extern "C" U original_word(State*);
constexpr U stream = 0x5ea6ba9fu;
constexpr unsigned width=512, groups=11, tasks=45, repeats=2048;
alignas(64) static std::array<U,width> input;

static U model(U x) {
    x=x*0xb5297a4du+stream;
    x=(x^(x>>8))+0x68e31da4u;
    x=(x^(x<<8))*0x1b56c4e9u;
    x=(x^(x>>8))*0x92d68ca2u;
    return x^(x>>8);
}

static U advance(U& n) {
    n=1664525u*n+1013904223u;
    return n;
}

static void generate(unsigned k) {
    U rnd=27144646;
    for(unsigned j=0;j<width;++j) {
        U a=advance(rnd);
        if(a==1) a=17;
        switch(k) {
            case 0: input[j]=1; break;
            case 1: input[j]=0; break;
            case 2: input[j]=std::numeric_limits<U>::max(); break;
            case 3: input[j]=a; break;
            case 4: input[j]=(j%2==0 ? 1 : a); break;
            default: {
                unsigned hits=(k-5)%3;
                input[j]=j<width*(hits==0 ? 1 : hits==1 ? 8 : 15)/16 ? 1 : a;
            }
        }
    }
    if(k>=8) {
        for(unsigned j=width-1;j>0;--j) std::swap(input[j],input[(advance(rnd)>>5)%(j+1)]);
    }
}

static Total ns() {
    timespec t{};
    if(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)) std::abort();
    return Total(t.tv_sec)*1000000000ull+t.tv_nsec;
}

template <unsigned task>
[[gnu::noinline]] static Total run(unsigned iterations) {
    Total sum=0;
    State state{1,stream};
    for(unsigned pass=0;pass<iterations;++pass) {
        for(unsigned j=0;j<width;++j) {
            if constexpr(task==0) {
                original_init(&state,input[j]);
                sum+=state.counter+Total(state.stream);
            } else if constexpr(task==1) {
                original_set(&state,input[j]);
                sum+=state.counter+Total(state.stream);
            } else if constexpr(task==2) {
                state={input[j],stream};
                sum+=original_word(&state);
            } else if constexpr(task==3) {
                if(j&1) original_set(&state,input[j]);
                else original_init(&state,input[j]);
                sum+=state.counter+Total(state.stream);
            } else {
                sum+=original_word(&state);
            }
        }
    }
    return sum;
}

static Total expected(unsigned kind,unsigned cycles) {
    Total sum=0;
    if(kind==4) {
        for(unsigned i=1;i<=cycles*width;++i) sum+=model(i);
        return sum;
    }
    for(auto x:input) sum+=model(x)+Total(kind==1 ? stream:0u);
    return sum*cycles;
}

static void verify() {
    for(auto x:input) {
        State s{~x,stream};
        original_init(&s,x);
        if(s.counter!=model(x)||s.stream!=0) std::abort();
        s={~x,0xdeadbeefu};
        original_set(&s,x);
        if(s.counter!=model(x)||s.stream!=0xdeadbeefu) std::abort();
        s={x,stream};
        if(original_word(&s)!=model(x)||s.counter!=x+1||s.stream!=stream) std::abort();
    }
}

int main(int argc,char** argv) {
    if(argc!=2) return 1;
    auto round=static_cast<unsigned>(std::strtoul(argv[1],nullptr,10));
    if(round!=255&&round>=8) return 2;
    constexpr auto calls=std::array{run<0>,run<1>,run<2>,run<3>,run<4>};
    for(unsigned step=0;step<tasks;++step) {
        const auto start=round==255?0:11*(round/2);
        const auto number=(start+(round!=255&&round%2?tasks-1-step:step))%tasks;
        const auto kind=number/groups;
        generate(number%groups);
        verify();
        const auto warm=calls[kind](32);
        if(warm!=expected(kind,32)) return 3;
        const auto wanted=expected(kind,repeats);
        const auto t=round==255?0:ns();
        const auto measured=calls[kind](repeats);
        const auto elapsed=round==255?0:ns()-t;
        if(measured!=wanted) return 4;
        std::printf("%u %llu %llu %llu\n",number,
                    static_cast<unsigned long long>(warm), static_cast<unsigned long long>(measured),
                    static_cast<unsigned long long>(elapsed));
    }
}
