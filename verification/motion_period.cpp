// One isolated original or trial parent, exercised with the same value layouts.
#define main prior_motion_driver
#include "../benchmarks/motion_parent.cpp"
#undef main

#define main check_quadrants
#include "../benchmarks/band_trig_native.cpp"
#undef main

// motion_parent.compile_fixture checks the executable mapping and the actual
// bytes at these addresses in each ELF. Use the original entry points.
using AngleFunction = S (*)(const S *);
extern "C" S quarter_wave(const S *p) {
    return reinterpret_cast<AngleFunction>(0x34920b0)(p);
}
extern "C" S sine_word(const S *p) {
    return reinterpret_cast<AngleFunction>(0x3492320)(p);
}
extern "C" S cosine_word(const S *p) {
    return reinterpret_cast<AngleFunction>(0x3492460)(p);
}

static int check_callers() {
    if (check_quadrants()!=0) fail("folded angle");
    Word zero=0, positive=0, negative=0;
    for (const U start : {U{0}, U{0}-period, sign, sign-period}) {
        for (U i=0;i<period;++i) {
            const S a=std::bit_cast<S>(start+i);
            const S b=std::bit_cast<S>(start+i+quarter);
            const S x=folded((a%S(period)+S(period))%S(period));
            const S y=folded((b%S(period)+S(period))%S(period));
            const S expected=y ? x*100000/y : S{0xffffffff};
            S input=a;
            const S left=reinterpret_cast<AngleFunction>(0x34923c0)(&input);
            const S right=reinterpret_cast<AngleFunction>(0x3492500)(&input);
            const S ratio=reinterpret_cast<AngleFunction>(0x34925a0)(&input);
            if (input!=a || x!=left || y!=right || ratio!=expected) {
                std::fprintf(stderr,"angle %lld, expected %lld, got %lld\n",
                             static_cast<long long>(a),static_cast<long long>(expected),
                             static_cast<long long>(ratio));
                return 3;
            }
            zero+=y==0;
            positive+=y>0;
            negative+=y<0;
        }
    }
    write_exact(std::array<Word,3>{zero,positive,negative});
    return std::fflush(stdout)!=0;
}

int main(int argc,char **argv) {
    if (argc==2 && !std::strcmp(argv[1],"callers")) return check_callers();
    if (argc!=1) fail("invalid request");
    Input x{};
    std::array<Word,3> spec{};
    read_exact(&x,1);
    read_exact(&spec,1);
    const auto [field,first,count] = spec;
    if ((field!=8 && field!=9 && field!=17) || count==0 || count>628401 ||
        std::fgetc(stdin)!=EOF || std::ferror(stdin)) fail("angle range");
    const Word index=x[14]&0xffffff;
    if (x[21]>5 || (x[21]>=3 && index>=x[22]) || (x[21]==2 && index<x[22]))
        fail("database");
    slots.resize(x[21]>=3 ? index+1 : 1);
    _mm_setcsr(0x1f80);
    Frame f{};
    prepare(f,x);
    for (Word i=0; i<count; ++i) {
        // Both the direct argument and the wrapped high end use unsigned addition.
        x[field]=first+i;
        if (field!=17) put<Word>(f.object.data()+(field==8 ? 0xb10 : 0xb20),x[field]);
        const auto before=f;
        call<true>(f,x);
        if (f.object!=before.object || f.db!=before.db || f.invalid!=before.invalid ||
            f.system!=before.system || _mm_getcsr()!=0x1f80) fail("unexpected state");
        for (std::size_t p=0; p<f.point.size(); ++p)
            if ((p<8 || p>=38) && f.point[p]!=before.point[p]) fail("write past point");
        write_exact(observed(f));
    }
    return std::fflush(stdout)!=0;
}
