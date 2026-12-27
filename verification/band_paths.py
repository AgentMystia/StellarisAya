"""Prove the branch, the low-word corrections and the join from linked instructions."""
from capstone.x86_const import X86_OP_IMM,X86_OP_REG

from . import band_math as m
from .register_machine import (State,Arena,code_at,compare,conjunction,disjunction,
                               extend,inv,mismatches,smt,summary,walk,word)
from .root_flow import LOOPS,require


class Registers(State):
    def copy(self):
        return Registers(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jae":
            return inv(super().condition("jb"))
        if op=="jl":
            return inv(super().condition("jge"))
        return super().condition(op)

    def execute(self,arena,i):
        if i.mnemonic not in ("sbb","dec"):
            return super().execute(arena,i)
        args=i.operands
        require(args[0].type==X86_OP_REG and args[0].size==4 and not any(i.prefix),
                "unexpected destination width")
        name=i.reg_name(args[0].reg)
        if i.mnemonic=="sbb":
            require(len(args)==2 and args[1].type==X86_OP_IMM and args[1].imm in (0,1) and
                    "cf" in self.flags,"unmodelled borrow")
            # Include immediate 1 solely for the deliberately damaged cases.
            sub=plus(word(args[1].imm,32),f"(ite {self.flags['cf']} {word(1,32)} {word(0,32)})")
        else:
            require(len(args)==1,"unexpected decrement")
            sub=word(1,32)
        self.put(arena,name,f"(bvsub {self.reg(name)} {sub})")
        # No dependent instruction uses these flags before a fresh CMP.
        # Treat a later flag read without an intervening definition as an error.
        self.flags={}
        self.shift=None


def entry(**new):
    s=State.entry()
    return Registers(s.gpr|new,{})


def le(x,y):
    return f"(bvule {x} {y})"


def lt(x,y):
    return f"(bvult {x} {y})"


def bounds(x,a,b):
    return conjunction(le(word(a),x),lt(x,word(b)))


def plus(x,y):
    return f"(bvadd {x} {y})"


def minus(x,y):
    return f"(bvsub {x} {y})"


def predicate(p):
    return f"(ite {p} {word(1)} {word(0)})"


def specification(site,info):
    tangent=info["positions"]["tangent"]
    middle=info["positions"]["middle"]
    cached=info["positions"]["cached"]
    div=info["cached"]
    end=LOOPS[site][-1]
    require(middle==tangent+17 and cached==middle+(2 if site=="root_a" else 3)
            and div==cached+(7 if site=="root_a" else 8),"different continuation")
    return tangent,middle,cached,div,end


def reach(arena,image,site,info):
    """Use the exact interface proved by split_paths.initial for the existing gates."""
    p=info["positions"]
    n=LOOPS[site][0]
    carry=n if site=="root_b" else f"(bvlshr {n} {word(1)})"
    start=entry(rsi=carry)
    targets={p[k] for k in ("low","power","tangent","cap","wide","linear")}
    code=code_at(image,(p["entry"],p["tangent"]))
    paths=walk(arena,code,p["entry"],targets,start)
    failures=[]
    group=bounds(n,m.BASE,m.BASE+m.WORD)
    for row in paths:
        if row.stop==p["tangent"]:
            valid=conjunction(group,f"(= {row.state.gpr['rsi']} {word(2)})",
                              f"(= {row.state.gpr['rdx']} {n})",f"(= {row.state.gpr[n]} {n})")
        else:
            valid=inv(group)
        failures.append(conjunction(row.condition,inv(valid)))
    failures.append(inv(disjunction(*(r.condition for r in paths))))
    arena.check("high_word",conjunction(bounds(n,8,1<<63),disjunction(*failures)))
    return summary(paths)


def prove(baseline,image,site,info,*,reject=None):
    """The old tangent receives n in RDX, high-word 2 in RSI and the intact input.

    No exit compares RAX before the restored MOV EAX on fallback. Check
    fallback at DIV itself and the new path up to the *original* TEST.
    """
    n=LOOPS[site][0]
    high="rbx" if site=="root_a" else "r10"
    tangent,middle,cached,div,end=specification(site,info)
    band=info["band"]
    outside=band+53
    finish=div+5
    old=code_at(baseline,(tangent,div))
    code=code_at(image,(tangent,middle-1),(middle,div),
                 (band,outside+22),(finish,finish+(21 if site=="root_a" else 22)))
    # These cuts are computed as instruction boundaries, not a model of
    # the surrounding function's register allocator.
    first=band+2
    square=band+19
    corrections=band+24
    require(all(s in code for s in (first,square,corrections,outside)) and
            code[square].mnemonic=="mov" and code[corrections].mnemonic=="lea","band cuts")
    start=entry(rsi=word(2),rdx=n)
    paths={}
    with Arena() as a:
        paths["high_word"]=reach(a,image,site,info)
        def obligation(name,runs,domain,cases):
            paths[name]=summary(runs)
            a.check(name,conjunction(domain,mismatches(runs,cases)),"sat" if reject==name else "unsat")

        # The unaffected Ra block itself is the specification outside.
        walk_old,=walk(a,old,tangent,{div},start)
        require(walk_old.stop==div and walk_old.condition=="true","old tangent has a side exit")
        expected=walk_old.state.copy()
        expected.flags={}
        expected.shift=None
        # DIV ignores incoming flags. The byte projection separately
        # verifies that the final ADD feeding it is unchanged.
        inside=bounds(n,m.LO,m.HI)
        group=bounds(n,m.BASE,m.BASE+m.WORD)
        scale=f"(bvmul {n} {word(m.MULTIPLIER)})"
        prev=extend(smt.extract(minus(n,word(m.LO)),32),32)
        t=plus(f"(bvlshr {scale} {word(45)})",word(m.BIAS))
        dispatch=walk(a,code,tangent,{div,square},start)
        obligation("guard_seed_fallback",dispatch,group,
                   {div:(inv(inside),expected),square:(inside,entry(rax=prev,rdx=n,rsi=t))})

        # The 32-bit product projects t^2 exactly modulo 2^32. Bounds
        # on the discarded word are proved over the integer partition.
        mul=walk(a,code,square,{corrections},entry())
        low=extend(smt.extract("(bvmul rsi rsi)",32),32)
        obligation("square_word",mul,"true",{corrections:("true",entry(rdx=low))})

        # Deliberately allow unrelated n, t and low(t*t). The only
        # constraints here are ranges; no numerical square-root axiom.
        t="rsi"
        R=plus("rdx",word(m.BASE))
        domain=conjunction(inside,bounds(t,m.FIRST,m.LAST+1),
                           bounds("rdx",m.DELTA,m.HI-m.BASE+1))
        r=minus(t,predicate(lt(n,R)))
        z=minus(t,predicate(lt(plus(n,word(1)),R)))
        total=plus(plus(t,z),predicate(le(plus(R,t),n)))
        target=entry(rax=total,rdx=z,rsi=r)
        target.gpr[high]=word(0xb504f333)
        target.flags=compare(z,r)
        correction=walk(a,code,corrections,{cached,end},entry())
        obligation("terminal",correction,domain,{end:("true",target),cached:("false",entry())})
        return dict(queries=a.answers,paths=paths)
