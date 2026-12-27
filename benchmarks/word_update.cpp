/* Measure complete same-address parent calls with two carried state words.
   The independent reference and the comparisons run outside the clock. */
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <numeric>

using Word = std::uint32_t;
using Wide = std::uint64_t;
extern "C" void word_update(Word *, Word *, const std::uint8_t *, int);

struct State {
    Word value, tail;
    bool operator==(const State &) const = default;
    Wide bits() const { return (Wide(value)<<32) | tail; }
};

struct Slice {
    const std::uint8_t *data;
    unsigned size;
};

constexpr unsigned sizes[] = {
    0,1,2,3,4,5,7,8,9,12,15,16,17,31,32,63,64,128,255,256,512,1024,4096,16384
};
constexpr unsigned mixture[] = {0,1,2,3,4,5,7,8,9,15,16,17,31,64,128,256};
alignas(64) static std::uint8_t payload[16384 + 4096];

static unsigned model(State &state, Slice input) {
    auto mix = [&](Word w) {
        Word term = std::rotl(w*0xcc9e2d51u, 15)*0x1b873593u;
        state.value = std::rotl(state.value ^ term, 13)*5u+0xe6546b64u;
        return term;
    };
    auto *p = input.data;
    unsigned n = input.size;
    Word used = state.tail & 3;
    while (n && used) {
        state.tail = Word(*p++)<<24 | state.tail>>8;
        --n;
        used = (used+1)&3;
        if (!used) state.tail = mix(state.tail);
    }
    const unsigned count = n/4;
    while (n >= 4) {
        Word v;
        std::memcpy(&v, p, sizeof(v));
        mix(v);
        p += 4;
        n -= 4;
    }
    while (n) {
        state.tail = Word(*p++)<<24 | state.tail>>8;
        --n;
        ++used;
    }
    state.tail = (state.tail & 0xffffff00u) | used;
    return count;
}

static Wide now() {
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts)) std::abort();
    return Wide(ts.tv_sec)*1000000000u+ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    const unsigned round = std::strtoul(argv[1], nullptr, 10);
    const bool timed = round != 255;
    if (timed && round >= 8) return 2;
    Word stream = 27144646u;
    for (auto &x : payload) {
        stream = stream*1664525u+1013904223u;
        x = stream>>24;
    }
    constexpr auto basic = std::size(sizes);
    std::array<unsigned, basic+6> tasks{};
    std::iota(tasks.begin(), tasks.end(), 0);
    if (timed) {
        std::rotate(tasks.begin(), tasks.begin()+(round/2*7)%tasks.size(), tasks.end());
        if (round&1) std::reverse(tasks.begin(), tasks.end());
    }
    for (unsigned id : tasks) {
        const unsigned n = id < basic ? sizes[id] : 64;
        const bool varied = id == basic+5;
        const unsigned calls = varied ? 65536u :
            std::clamp((2097152u+std::max(n,1u)-1)/std::max(n,1u), 256u, 262144u);
        const unsigned buffered = id >= basic+2 && id < basic+5 ? id-basic-1 : 0;
        std::array<Slice, 64> batch{};
        for (unsigned i = 0; i < batch.size(); ++i) {
            unsigned offset = varied ? i : id == basic ? 1 : id == basic+1 ? 63 : 0;
            batch[i] = {payload+i*64+offset, varied ? mixture[i%std::size(mixture)] : n};
        }
        State actual{0x10203040u, 0xf0e0d000u|buffered}, expected = actual;
        for (auto x : batch) {
            word_update(&actual.value, &actual.tail, x.data, x.size);
            model(expected, x);
            if (actual != expected) return 3;
        }
        const Wide first = actual.bits();
        const Wide start = timed ? now() : 0;
        for (unsigned i = 0; i < calls; ++i) {
            auto x = batch[i&63];
            word_update(&actual.value, &actual.tail, x.data, x.size);
        }
        const Wide elapsed = timed ? now()-start : 0;
        unsigned bytes = 0, words = 0;
        for (unsigned i = 0; i < calls; ++i) {
            const auto x = batch[i&63];
            bytes += x.size;
            words += model(expected, x);
        }
        if (actual != expected || (timed && !elapsed)) return 4;
        std::printf("%u %u %u %u %lu %lu %lu\n", id, calls, bytes, words,
                    first, actual.bits(), elapsed);
    }
}
