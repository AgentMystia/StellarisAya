// Complete same-RVA grid function, with no game state or library imports
// from the game. Compare both the just-reset and repeatedly updated rows.
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <numeric>

struct Cell {
    int16_t x, y;
    int32_t distance;
    uint8_t flag, rest[3];
};
static_assert(sizeof(Cell) == 12 && alignof(Cell) == 4);
struct Grid { uint64_t pad; Cell *cells; };
extern "C" void sweep(uint32_t, int32_t, uint32_t, Grid *);

constexpr unsigned batch = 64;
constexpr unsigned capacity = 512;
constexpr std::array<unsigned,13> width{0,1,2,7,31,512,512,512,512,512,512,512,512};
using Input = std::array<Cell,2 * capacity>;
alignas(64) Input initial[batch], working[batch], reference[batch];
Grid grid[batch];

static uint32_t word(uint32_t &state) {
    state = 1664525u * state + 1013904223u;
    return state;
}

static uint8_t tag(unsigned pattern, unsigned i, unsigned j, uint32_t value) {
    switch (pattern) {
        case 5: return 0;
        case 6: return 1;
        case 7: return i & 1;
        case 8: return j;
        case 9: return (i/16) & 1;
        case 10: return (value>>24) < 5;
        case 11: return ((i*19u + j*47u + (value>>26)) / 256u) & 1;
        default: return value>>31;
    }
}

static void init(unsigned id, unsigned n) {
    uint32_t state = 27144646;
    for (unsigned j=0;j<batch;++j) {
        grid[j] = {0, working[j].data()};
        for (unsigned i=0;i<2*n;++i) {
            auto &cell = initial[j][i];
            cell.x = int16_t((word(state)>>24)-128u);
            cell.y = int16_t((word(state)>>24)-128u);
            cell.flag = tag(id,i%n,i/n,word(state));
            cell.distance = int32_t(word(state)>>15) * (cell.flag ? -1 : 1);
            for (auto &v : cell.rest) v = word(state)>>24;
        }
    }
}

static void step(Cell &dst, const Cell &src, bool vertical) {
    int16_t x = int16_t(src.x+!vertical), y = int16_t(src.y+vertical);
    unsigned key = 2*dst.flag + src.flag;
    int32_t distance;
    if (key == 1) {
        x=0; y=0; distance=0;
    } else if (key == 2) {
        x=!vertical; y=vertical; distance=-1;
    } else {
        uint32_t s = uint32_t(x*x) + uint32_t(y*y);
        distance = std::bit_cast<int32_t>(key==0 ? s : 0u-s);
    }
    if (key < 2 ? distance < dst.distance : distance > dst.distance) {
        dst.distance = distance;
        dst.x = x;
        dst.y = y;
    }
}

static void model(unsigned row,unsigned n,Cell *cells) {
    Cell *to=cells+n*row, *from=cells+n*(1-row);
    for (unsigned i=0;i<n;++i) step(to[i],from[i],true);
    for (unsigned i=1;i<n;++i) step(to[i],to[i-1],false);
    for (unsigned i=n;i>1;--i) step(to[i-2],to[i-1],false);
}

static uint64_t now() {
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)) std::abort();
    return uint64_t(ts.tv_sec)*1000000000ull + ts.tv_nsec;
}

static uint64_t validate(unsigned n) {
    uint64_t sum=0;
    for (unsigned j=0;j<batch;++j) {
        const auto *p=working[j].data();
        if (std::memcmp(p,reference[j].data(),2*n*sizeof(Cell))) std::abort();
        for (unsigned i=0;i<2*n;++i)
            sum = (sum*1000003u) ^ (uint64_t(uint32_t(p[i].distance))<<32)
                  ^ (uint64_t(uint16_t(p[i].x))<<16) ^ uint16_t(p[i].y);
    }
    return sum;
}

int main(int argc,char **argv) {
    if (argc!=2) return 2;
    unsigned round=std::strtoul(argv[1],nullptr,10);
    std::array<unsigned,width.size()*2> tasks{};
    std::iota(tasks.begin(),tasks.end(),0);
    std::rotate(tasks.begin(),tasks.begin()+(round/2*7)%tasks.size(),tasks.end());
    if (round&1) std::reverse(tasks.begin(),tasks.end());
    for (unsigned task : tasks) {
        bool reset=task&1;
        unsigned id=task/2, n=width[id];
        unsigned size=2*n*sizeof(Cell);
        unsigned iters=std::max(4u,(2048u+std::max(n,1u)-1)/std::max(n,1u));
        init(id,n);
        for (unsigned j=0;j<batch;++j) {
            working[j]=reference[j]=initial[j];
            sweep(j&1, j&1 ? -1 : 1, n, &grid[j]);
            model(j&1,n,reference[j].data());
        }
        auto first=validate(n);
        const uint64_t start=now();
        for (unsigned i=0;i<iters;++i) {
            for (unsigned j=0;j<batch;++j) {
                if (reset) std::memcpy(working[j].data(),initial[j].data(),size);
                sweep(j&1, j&1 ? -1 : 1, n, &grid[j]);
            }
        }
        const uint64_t elapsed=now()-start;
        if (!reset) {
            for (unsigned i=0;i<iters;++i)
                for (unsigned j=0;j<batch;++j) model(j&1,n,reference[j].data());
        }
        auto last=validate(n);
        std::printf("%u %u %u %lu %lu %lu\n", task,n,iters*batch,first,last,elapsed);
    }
}
