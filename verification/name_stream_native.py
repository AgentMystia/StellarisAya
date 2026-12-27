"""Test the private-slot condition by an intervention between two calls."""
from unittest.mock import patch

from patcher import build
from . import name_entry_native as initial,name_guard_native as simple


def driver():
    return simple.replace(initial.runner(),"8192u : 512u","32768u : 2048u")


def extra(key):
    code=simple.CPP.read_text()
    code=simple.replace(code,"volatile std::sig_atomic_t phase,seen;",r"""
volatile std::sig_atomic_t phase,seen,converge;
unsigned converged[2]{},published_word[2]{};""")
    code=simple.replace(code,"(name_base+index_at)=7;","(name_base+index_at)=converge?41:7;")
    # The experiment ends at the next operand fault. Neither test program
    # returns through the deliberately changed word.
    code=simple.replace(code,"    if (!phase) siglongjmp(finish,2);",r"""
    if (!phase) siglongjmp(finish,2);
    if (phase==5 && t.addr==late_slot) {
        access_page(late_slot,PROT_READ|PROT_WRITE);
        *reinterpret_cast<volatile W*>(late_slot)=late_row;
        *reinterpret_cast<volatile W*>(frame_sp-8)=0x1573;
        phase=6;
        return;
    }
    if (phase==6 && t.addr==name_base) siglongjmp(finish,3);
""")
    code=simple.replace(code,"    verify(now.addr==old.addr && now.word==old.word);",r"""
    verify(now.addr==old.addr);
    if (category==5 && idx==1 && variant==1 && reuse_word) {
        verify(now.word==0x1573 && old.word==0x1076226);
    } else verify(now.word==old.word);
""")
    code=simple.replace(code,"    auto& c=sums[variant];",r"""
    if (category==5) {
        verify(status==3 && seen==2 && phase==6);
        verify(trace[0].word==0x1076226);
        same(0,positions[variant][4],true);
        same(1,positions[variant][1],false);
        ++published_word[variant];
        phase=0;
        return;
    }
    if (category==6) {
        verify(status==1 && phase==4 && seen==4);
        same(0,positions[variant][1],false);
        same(1,positions[variant][2],false);
        same(2,positions[variant][3],false);
        verify(trace[2].values[2]==41);
        same(3,hit,false);
        verify(trace[3].values[12]==W(expect));
        ++converged[variant];
        phase=0;
        return;
    }
    auto& c=sums[variant];""")
    code=simple.replace(code,"    for (const auto& c:sums)",r"""
    category=6;
    converge=1;
    for (int n=1;n<=32;++n) for (int j=0;j<n;++j)
        for (int prior:{0,1}) for (int longer:{0,1}) for (variant=0;variant<2;++variant) {
            line_index=n;
            auto q=y.fill(n,false,j,87);
            auto p=x.fill(n+longer,false,j,201);
            a.set(p,n+longer);
            match.set(q,n);
            W table[]={W(&pre),W(&a),W(&pre)};
            late_slot=W(table+2);
            late_row=W(&match);
            name_base=W(p);
            key_base=W(q);
            index_at=W(j);
            access_page(name_base,PROT_NONE);
            phase=1;
            trial(table+1-prior,2+prior,n,q,prior+longer);
            verify(p[j]==41 && q[j]==41 && table[2]==W(&match));
        }
    converge=0;
    category=5;
    for (int n=1;n<=32;++n) {
        line_index=n;
        auto q=y.fill(n,false,0,77);
        auto p=x.fill(n,false,0,12);
        a.set(p,n);
        W* tail=reinterpret_cast<W*>(z.p+page-8);
        tail[0]=W(&pre);
        late_slot=W(z.p+page);
        late_row=W(&a);
        name_base=W(p);
        for (variant=0;variant<2;++variant) {
            access_page(late_slot,PROT_NONE);
            access_page(name_base,PROT_NONE);
            phase=5;
            trial(tail,2,n,q,-1);
            x.enable();
        }
    }
    for (int i=0;i<2;++i) verify(converged[i]==2112 && published_word[i]==32);
    for (const auto& c:sums)""")
    return "constexpr bool reuse_word="+("true" if key=="U" else "false")+";\n"+code


def signals(folder,stock,image,d):
    program=extra(d["key"])
    template=folder.parent/"stream.cpp"
    template.write_text(program)
    with patch.object(simple,"CPP",template):
        saved=initial.signals(folder,stock,image,d)
    return saved|dict(interventions=32,changed_words=32 if d["key"]=="U" else 0,converged=2112,
                      observations=build.digest(program.encode()))
