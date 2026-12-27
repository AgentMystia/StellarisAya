"""Link the changed D front end and both positive loops to the integer recurrence."""
from patcher import fourth_cost as product
from . import band_math as m,fourth_paths as d
from .band_paths import bounds,entry,lt,plus,minus
from .register_machine import Arena,code_at,compare,conjunction,inv,mismatches,summary,walk,word
from .root_flow import require


START,SMALL,WIDE,RETRY,EXIT=d.SITE[1:]
CUT=0x1c2ba04
DIV0=WIDE+5
POST=DIV0+3
BASE=d.ENTRY
SHORT,BIG,LONG,FAST=(BASE+i for i in (9,38,64,91))
LAST=BASE+product.PLAN.width-1056


def proof(raw,image,reference,*,negative=None):
    """The closed form is already checked on D. Match all of its linked instructions."""
    require(raw[START:CUT]==image[START:CUT] and raw[WIDE:EXIT]==image[WIDE:EXIT],"old division suffix")
    require(reference[d.ENTRY+25:d.LAST-5]==image[FAST:LAST-5] and
            reference[d.LAST-5]==image[LAST-5]==0xe9,"changed terminal section")
    old=code_at(raw,(START,d.END),(SMALL,EXIT))
    code=code_at(image,(START,d.END),(SMALL,EXIT),(BASE,LAST))
    require(code[LAST-5].operands[0].imm==EXIT and
            [(code[k].mnemonic,code[k].op_str) for k in (DIV0,BASE+13,BASE+69)]==
            [("idiv","rsi"),("div","esi"),("div","rsi")],"division widths")
    # Old positive DIV and the original IDIV share a common sum and exit.
    require(raw[RETRY:d.END]==bytes.fromhex("4889d64889f84809d048c1e82075d489f831d2f7f6ebd4"),
            "original width test")
    require(raw[WIDE:POST]==bytes.fromhex("4889f8489948f7fe"),"initial signed divide")
    steps={}
    with Arena() as a:
        def accept(name,traces,domain,cases):
            steps[name]=summary(traces)
            a.check(name,conjunction(domain,mismatches(traces,cases)),"sat" if name==negative else "unsat")
        n="rdi"
        tiny=lt(n,word(2))
        high=inv(lt(n,word(1<<63)))
        half=f"(bvlshr {n} {word(1)})"
        inside=bounds(n,m.LO,m.HI)
        small=entry(rsi=n)
        small.flags=compare(n,word(2))
        original_signed=entry(rax=n,rsi=half,rdx=word(-1))
        # OF after a one-bit logical shift equals the old sign bit.
        # The first negative division cannot trap: y >= 2^62 and |q| <= 2.
        route=walk(a,code,START,{EXIT,DIV0,SHORT,LONG,FAST},entry())
        narrow=bounds(n,2,1<<32)
        full=bounds(n,1<<32,1<<63)
        accept("partition",route,"true",{
            EXIT:(tiny,small),DIV0:(high,original_signed),
            SHORT:(narrow,entry(rax=word(0),rsi=half)),
            LONG:(conjunction(full,inv(inside)),entry(rax=minus(n,word(m.LO)),rsi=half)),
            FAST:(inside,entry(rax=minus(n,word(m.LO)),rsi=half))})
        original=walk(a,old,START,{EXIT,DIV0,0x1c2ba40},entry())
        accept("original_signed",original,high,{
            DIV0:("true",original_signed),EXIT:("false",entry()),0x1c2ba40:("false",entry())})
        # Compare fresh dividend and divisor at every pass. RDI is the
        # unmodified original n. RSI already holds this pass's positive y.
        for label,here,pc,cap in (("narrow",SHORT,BASE+13,1<<32),("wide",LONG,BASE+69,1<<63)):
            limit=bounds(n,2,cap)
            divisor=bounds("rsi",1,cap)
            setup=walk(a,code,here,{pc},entry())
            accept(label+"_operands",setup,conjunction(limit,divisor),{
                pc:("true",entry(rax=n,rdx=word(0)))})
        # RAX = q after division. The proof needs only nonnegative
        # quantities, their bounds, and the absence of signed overflow.
        y,q="rsi","rax"
        safe=conjunction(bounds(y,1,1<<62),bounds(q,0,3037000502))
        total=plus(q,y)
        z=f"(bvlshr {total} {word(1)})"
        done=inv(lt(z,y))
        accept_state=entry(rax=total,rdx=z,rsi=y)
        accept_state.flags=compare(z,y)
        continuing=entry(rax=total,rdx=z,rsi=z)
        continuing.flags=compare(z,y)
        a.check("sum_bound",conjunction(safe,inv(lt(total,word(1<<63)))))
        accept("original_step",walk(a,old,POST,{RETRY,EXIT},entry()),safe,
               {EXIT:(done,accept_state),RETRY:(inv(done),accept_state)})
        for name,addr,retry in (("narrow_step",BASE+15,SHORT),("wide_step",BASE+72,LONG)):
            traces=walk(a,code,addr,{retry,EXIT},entry())
            accept(name,traces,safe,{EXIT:(done,accept_state),retry:(inv(done),continuing)})
        # The direct path overwrites RDX at MOV EDX,ESI and neither
        # reads it nor any prior flag before that instruction.
        tangent=walk(a,code,FAST,{FAST+17},entry())
        seed=plus(f"(bvlshr (bvmul {n} {word(m.MULTIPLIER)}) {word(45)})",word(m.BIAS))
        accept("same_tangent",tangent,inside,{FAST+17:("true",entry(rsi=seed))})
    return dict(queries=a.answers,paths=steps)
