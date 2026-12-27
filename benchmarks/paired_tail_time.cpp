// parent.inc is exactly the part of copy_parent.cpp before main. The original
// driver and input generator stay untouched, including all wide-multiply cases.
#include "parent.inc"

namespace {
constexpr U count_extra=std::size(sizes)-1;
constexpr U tasks=total_cases+2*count_extra;
static_assert(total_cases==204 && tasks==224);
Case sample(U id) {
    if (id<total_cases) return decode(id);
    U group=id-total_cases;
    return {sizes[1+group%count_extra],5+group/count_extra,100000};
}
Expected setup(Case c) {
    if (c.style<5) return prepare(c);
    Expected e=prepare({c.n,1,100000});
    require(!e.count && e.inc==~0u && !e.exc);
    for (U i=0;i<c.n;i++) {
        U key=source.keys[i];
        U code=key*261u+key/11u;
        bool accepted=c.style==5 ? code%4==1 : code%16!=2;
        table[key].words[0x9c/4]=accepted ? 0x80000000u : 0;
        if (accepted) {
            reference.keys[e.count]=key;
            reference.rows[e.count]=source.rows[i];
            ++e.count;
        }
    }
    e.fields.size=e.fields.count=e.count;
    return e;
}
}

int main(int argc,char** argv) {
    require(argc==2);
    const bool check=std::string_view(argv[1])=="check";
    const U round=std::strtoul(argv[1],nullptr,10);
    for(U t=0;t<tasks;t++) {
        const U id=((round&1 ? tasks-1-t : t)+(round/2)*43)%tasks;
        Case job=sample(id);
        if (check && job.scale!=100000 && job.style==0 && job.n) {
            auto alternate=prepare(job,true);
            auto model=source;
            run(job,alternate,1);
            verify(alternate,model);
        }
        const auto expected=setup(job);
        const auto original=source;
        run(job,expected,1);
        verify(expected,original);
        W label=0;
        for (auto const& row:actual.rows) label=fold(fold(fold(label,W(row.amount)),row.id),row.padding);
        for (U key:actual.keys) label=fold(label,key);
        const U size=std::max(job.n,1u);
        const U reps=check?2u:std::max(1024u,(262144+size-1)/size);
        const W start=clock_ns();
        const W consumed=run(job,expected,reps);
        const W ns=clock_ns()-start;
        verify(expected,original);
        std::printf("%u %u %u %ld %u %lu %u %lu %lu\n",
                    id,job.n,job.style,job.scale,expected.count,label,reps,consumed,check?0:ns);
    }
}
