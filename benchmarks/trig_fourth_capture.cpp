// Reuse the previous value layout and original input restoration fields.
// Only the standalone verifier below runs. Its records are compared in memory.
#define main unused_motion_driver
#include "motion_parent.cpp"
#undef main
#include <sys/mman.h>

extern "C" {
    extern Word native_stack[512];
    extern Word native_state[50];
    extern unsigned char after_parent[];
    Word supplied[4]{},delivered[4]{},provider_offset{};
}

struct Stimulus {
    Row row;
    Word reads;
    std::array<Word,4> values;
};
static_assert(sizeof(Stimulus)==41*8);
static Frame f;

int main(int argc,char **argv) {
    if (argc!=2) fail("arguments");
    const bool staged=std::strcmp(argv[1],"staged")==0;
    if (!staged && std::strcmp(argv[1],"ordinary")!=0) fail("mode");
    constexpr auto capacity=sizeof(Slot)*(1u<<24);
    // A hint only. Never replace an existing mapping.
    auto *hint=reinterpret_cast<void *>(0x300000000ull);
    auto *table=static_cast<Slot *>(mmap(hint,capacity,PROT_READ|PROT_WRITE,
                                         MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    if (table!=hint) fail("private sparse table placement");
    Word count=0;
    read_exact(&count,1);
    if (!count || count>65536) fail("call count");
    for (Word i=0; i<count; ++i) {
        Stimulus sample{};
        read_exact(&sample,1);
        const auto& x=sample.row.input;
        if (x[19]>255 || x[21]>5 || sample.row.mxcsr!=0x1f80) fail("unexpected fields");
        f=Frame{};
        prepare(f,x);
        put<Word>(f.db.data()+0x18,reinterpret_cast<Word>(table));
        std::memcpy(f.point.data()+8,f.initial.data(),f.initial.size());
        f.angle=x[17];
        f.factor=x[18];
        motion_enabled=static_cast<unsigned char>(x[19]);
        motion_period=x[20];
        motion_database=x[21]<=1 ? 0 : reinterpret_cast<Word>(f.db.data());
        motion_invalid=reinterpret_cast<Word>(f.invalid.data());
        auto& slot=table[x[14]&0xffffff];
        slot={0,x[21]<4 ? 0 : reinterpret_cast<Word>(f.system.data())};
        const auto pristine=f;
        const auto initial_slot=slot;
        std::memset(native_stack,0xa5,sizeof(native_stack));
        std::memset(native_state,0,sizeof(native_state));
        if (staged ? (sample.reads!=2 && sample.reads!=4) : sample.reads!=0) fail("pair count");
        provider_offset=0;
        for (int j=0; j<4; ++j) {
            supplied[j]=sample.values[j];
            delivered[j]=0;
        }
        _mm_setcsr(0x1f80);
        motion_checked(f.object.data(),f.point.data(),&f.angle,f.vector.data(),&f.factor);
        if (native_state[1]!=0x22 || native_state[6]!=0x26 ||
            native_state[7]!=reinterpret_cast<Word>(native_stack+512) ||
            native_state[12]!=0x32 || native_state[13]!=0x33 ||
            native_state[14]!=0x34 || native_state[15]!=0x35 ||
            native_stack[511]!=reinterpret_cast<Word>(after_parent) || native_state[49]!=0x1f80)
            fail("registers, MXCSR or stack");
        for (Word j=0; j<4; ++j)
            if (delivered[j]!=(j<sample.reads ? 1+j%2 : 0)) fail("load order");
        if (provider_offset!=8*sample.reads || f.object!=pristine.object ||
            f.system!=pristine.system || f.invalid!=pristine.invalid || f.db!=pristine.db ||
            initial_slot!=slot || observed(f)!=sample.row.output)
            fail("injection, output or object");
        for (std::size_t k=0; k<f.point.size(); ++k)
            if ((k<8 || k>=38) && f.point[k]!=pristine.point[k]) fail("point boundary");
        write_exact(observed(f));
        write_exact(native_state);
        write_exact(native_stack);
    }
    if (std::fgetc(stdin)!=EOF || munmap(table,capacity)!=0) fail("trailing input or mapping");
    return std::fflush(stdout)!=0;
}
