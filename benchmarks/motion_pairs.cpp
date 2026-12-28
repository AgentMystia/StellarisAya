// Independent responses to the angle loads in an isolated native parent.
#define main prior_motion_driver
#include "motion_parent.cpp"
#undef main

extern "C" {
    Word supplied[4]{}, delivered[4]{}, provider_offset{};
}
struct Stimulus {
    Row row;
    Word reads;
    std::array<Word,4> values;
};
static_assert(sizeof(Stimulus)==41*8);

int main(int argc, char** argv) {
    if (argc!=2) fail("mode");
    const bool verify=std::strcmp(argv[1],"verify")==0;
    if (!verify && std::strcmp(argv[1],"measure")!=0) fail("mode");
    std::array<Word,4> params{};
    read_exact(&params,1);
    auto [order,groups,repeats,count]=params;
    if (order>7 || groups!=21 || repeats>1000000 || !repeats || count!=groups*2)
        fail("staged dimensions");
    std::vector<Stimulus> data(count);
    read_exact(data.data(),count);
    if (std::fgetc(stdin)!=EOF || std::ferror(stdin)) fail("excess input");
    std::vector<Frame> frames(count);
    slots.resize(1);
    _mm_setcsr(0x1f80);
    auto invoke=[&](Word i) {
        const auto& item=data[i];
        provider_offset=0;
        std::memcpy(supplied,item.values.data(),sizeof(supplied));
        call<false>(frames[i],item.row.input);
    };
    auto check=[&](Word i) {
        const auto& item=data[i];
        if (provider_offset!=item.reads*8 || observed(frames[i])!=item.row.output ||
            _mm_getcsr()!=0x1f80) fail("provider or result");
        for (Word j=0;j<item.reads;++j)
            if (delivered[j]!=1+j%2) fail("load order");
    };
    for (Word i=0;i<count;++i) {
        const auto& item=data[i];
        if ((item.reads!=2 && item.reads!=4) || item.row.input[21]>2 ||
            item.row.mxcsr!=0x1f80) fail("unexpected template");
        auto& f=frames[i];
        prepare(f,item.row.input);
        const auto before=f;
        std::memset(delivered,0,sizeof(delivered));
        invoke(i);
        check(i);
        if (f.object!=before.object || f.db!=before.db || f.invalid!=before.invalid ||
            f.system!=before.system) fail("object state");
        for (std::size_t p=0;p<f.point.size();++p)
            if ((p<8 || p>=38) && f.point[p]!=before.point[p]) fail("point boundary");
        if (verify) write_exact(observed(f));
    }
    for (Word turn=0;turn<groups;++turn) {
        const Word g=((order/2)*3+(order%2 ? groups-1-turn : turn))%groups;
        const Word loops=verify ? 1 : repeats;
        const Word start=verify ? 0 : now();
        for (Word round=0;round<loops;++round) {
            invoke(2*g);
            invoke(2*g+1);
        }
        const Word ns=verify ? 0 : now()-start;
        check(2*g);
        check(2*g+1);
        write_exact(std::array<Word,3>{g,2*loops,ns});
    }
    return std::fflush(stdout)!=0;
}
