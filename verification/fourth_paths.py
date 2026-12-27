"""Prove the fourth root's all-word dispatch and the state before its original TEST."""
from patcher import build,fourth_root as product
from . import band_math as m
from .band_paths import bounds,entry,lt,le,plus,minus,predicate
from .register_machine import (Arena,code_at,compare,conjunction,extend,
                               inv,mismatches,smt,summary,walk,word)
from .root_flow import require


SITE=("rdi",0x1c2b9fa,0x1c2ba98,0x1c2ba10,0x1c2ba2d,0x1c2ba9b)
N,START,SMALL,WIDE,RETRY,EXIT=SITE
HOOK=0x1c2ba0a
END=0x1c2ba44
ENTRY=build.CODE+1056
SQUARE=build.CODE+1098
CORRECT=build.CODE+1103
LAST=build.CODE+product.PLAN.width


def prove(raw,image,*,reject=None):
    """On fallback, rejoin after MOV RAX,RDI. OR clears live flags in the original loop."""
    require(raw[START:HOOK]==image[START:HOOK] and raw[WIDE:EXIT]==image[WIDE:EXIT] and
            raw[HOOK:WIDE]==bytes.fromhex("eb210f1f4000"),"wrong division suffix")
    old=code_at(raw,(START,WIDE),(RETRY,RETRY+6),(SMALL,EXIT))
    code=code_at(image,(START,WIDE),(RETRY,RETRY+6),(SMALL,EXIT),(ENTRY,LAST))
    require(raw[RETRY:RETRY+9]==bytes.fromhex("4889d64889f84809d0"),"different fallback")
    records={}
    n=N
    with Arena() as a:
        def obligation(name,runs,domain,cases):
            records[name]=summary(runs)
            error=conjunction(domain,mismatches(runs,cases))
            a.check(name,error,"sat" if reject==name else "unsat")
        initial=entry()
        after=RETRY+6
        old_small,old_large=sorted(walk(a,old,START,{EXIT,after},initial),key=lambda s:-s.stop)
        require(old_small.stop==EXIT and old_large.stop==after,"wrong original cuts")
        tiny=lt(n,word(2))
        inside=bounds(n,m.LO,m.HI)
        target=entry(rsi=n)
        target.flags=compare(n,word(2))
        half=f"(bvlshr {n} {word(1)})"
        fallback=entry(rsi=half,rdx=half,rax=n)
        # Compare all GPRs on the return to the original OR, including
        # all incoming callee-saved state, regardless of initial flags.
        obligation("original",[old_small,old_large],"true",
                   {EXIT:(tiny,target),after:(inv(tiny),fallback)})
        seed=plus(f"(bvlshr (bvmul {n} {word(m.MULTIPLIER)}) {word(45)})",word(m.BIAS))
        dispatch=walk(a,code,START,{EXIT,after,SQUARE},initial)
        obligation("dispatch",dispatch,"true",{
            EXIT:(tiny,target),after:(conjunction(inv(tiny),inv(inside)),fallback),
            SQUARE:(inside,entry(rax=minus(n,word(m.LO)),rdx=half,rsi=seed))})
        projected=extend(smt.extract("(bvmul rsi rsi)",32),32)
        square=walk(a,code,SQUARE,{CORRECT},initial)
        obligation("square",square,"true",{CORRECT:("true",entry(rdx=projected))})
        # Independent inputs. Integer partition proves the high bits of
        # t^2 - 1, t^2 and t^2+t remain 2 for every reachable t.
        t="rsi"
        r2=plus(word(m.BASE),"rdx")
        domain=conjunction(inside,bounds(t,m.FIRST,m.LAST+1),
                           bounds("rdx",m.DELTA,m.HI-m.BASE+1))
        r=minus(t,predicate(lt(n,r2)))
        z=minus(t,predicate(lt(plus(n,word(1)),r2)))
        total=plus(plus(t,z),predicate(le(plus(r2,t),n)))
        want=entry(rsi=r,rdx=z,rax=total)
        want.flags=compare(z,r)
        terminal=walk(a,code,CORRECT,{EXIT},initial)
        obligation("terminal",terminal,domain,{EXIT:("true",want)})
        return dict(queries=a.answers,paths=records)
