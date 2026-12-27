// Check the three actual instruction prefixes, including incoming flags.
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstdio>

using Word=std::uint64_t;
using State=std::array<Word,4>;
using Fn=void(*)(State*,Word,Word,Word);
extern "C" {
    void orig1(State*,Word,Word,Word);
    void orig2(State*,Word,Word,Word);
    void orig3(State*,Word,Word,Word);
    void test1(State*,Word,Word,Word);
    void test2(State*,Word,Word,Word);
    void test3(State*,Word,Word,Word);
}

constexpr Word flags(Word a,Word b) {
    const Word d=a-b;
    const Word parity=!(std::popcount(static_cast<std::uint8_t>(d))&1);
    const Word zero=d==0;
    const Word sign=d>>63;
    const Word overflow=((a^b)&(a^d))>>63;
    return 0x202|(a<b)|(parity<<2)|((a^b^d)&16)|(zero<<6)|(sign<<7)|(overflow<<11);
}
int main() {
    constexpr Fn stock[]={orig1,orig2,orig3}, trial[]={test1,test2,test3};
    constexpr Word sign=Word(1)<<63;
    unsigned pairs=0;
    for (Word u : {Word(0),sign-128,~Word(255)})
    for (Word v : {Word(0),sign-128,~Word(255)})
    for (Word a=0;a<256;++a)
    for (Word b=0;b<256;++b)
    for (Word initial : {0x202u,0xad7u}) {
        const Word x=u+a,y=v+b;
        for (unsigned i=0;i<3;++i) {
            State l{},r{};
            stock[i](&l,y,x,initial);
            trial[i](&r,y,x,initial);
            State want{i==2 ? std::min(x,y) : x, y, i ? x-y : x, i ? flags(x,y) : initial};
            if (l!=r || l!=want) std::abort();
        }
        ++pairs;
    }
    std::printf("%u %u\n",pairs,3*pairs);
}
