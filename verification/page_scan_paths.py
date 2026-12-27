"""Induction at the precise, four-byte reads in a first-touch scan."""
from . import countdown,scan_refinement as scans
from .register_machine import (Arena,State,compare,conjunction,disjunction,inv,
                               mismatches,summary,walk,word)
from .countdown import Frame,add,sub
from .root_flow import require


def eq(x,y):
    return f"(= {x} {y})"


def less(x,y):
    return f"(bvult {x} {y})"


def mask(x,bits):
    return f"(bvand {x} {word(bits)})"


def same_page(x,y):
    return eq(mask(x,-4096),mask(y,-4096))


def pages(lanes):
    """The last successful byte anchors one whole readable page.

    For any distance in [1,B], the next byte has the same page number
    when the masked high bits of the final offset are nonzero. The
    converse at the very last byte justifies the exact fallback guard.
    """
    require(lanes in (4,8,16),"width")
    step=4*lanes
    x,y="rax","rbx"
    with Arena() as a:
        final=add(x,word(step))
        ok=inv(eq(mask(final,4096-step),word(0)))
        a.check("iff",inv(eq(ok,same_page(x,final))))
        domain=conjunction(less(word(0),y),inv(less(word(step),y)))
        a.check("all_bytes",conjunction(ok,domain,inv(same_page(x,add(x,y)))))
        # If the OS alignment check is enabled, a four-byte increment
        # leaves the alignment class of an already successful load intact.
        a.check("alignment",inv(eq(mask(x,3),mask(add(x,word(4)),3))))
        # A short tail can only shrink its remaining distance.
        left=add(x,word(4))
        pending=conjunction(domain,less(word(4),y),eq(mask(y,3),word(0)),same_page(x,add(x,y)))
        a.check("tail",conjunction(pending,inv(same_page(x,left))))
        a.check("wrong_bit",conjunction(inv(eq(mask(final,4096-step//2),word(0))),
                                         inv(same_page(x,final))),"sat")
        return a.answers


def prove(head,helper,spec,hit,miss,key,*,reject=False):
    """Map every transition to a hit, exhaustion or the next ordered read.

    For the original head, there is no premise on page accessibility.
    Every path leaving a relocated scalar or grouped cut stays on a
    previously read page or returns to the original PC with exact flags.
    """
    lanes=int(key[1:])
    checked=key.startswith("W")
    span=4*lanes
    code=countdown.program([*head,*helper])
    reads=[i for i in code.values() if countdown.memory(i)]
    require(len(reads)==lanes+2 and spec.step==4 and spec.scale==1,"read count")
    old=reads[0].address
    scalar=reads[-1].address
    group=reads[1].address
    p,e,b=spec.cursor,spec.limit,spec.base
    cuts={i.address for i in reads}|{hit,miss}
    size,zero,four=map(word,(span,0,4))
    key_word=word(spec.key,32) if isinstance(spec.key,int) else State.entry().reg(spec.key)
    match=eq("fetched",key_word)

    def registers(cursor,limit,flags=None):
        return Frame(State.entry().gpr|{p:cursor,e:limit},flags or {})

    def exit_at(q):
        return registers(q,e,compare(zero,zero))

    def cursor(q):
        return add(add(b,q),word(span-1))

    def usable(q):
        return inv(eq(mask(cursor(q),4096-span),zero)) if checked else "true"

    def encoded(q):
        return registers(cursor(q),sub(sub(e,q),size))

    def previous(q):
        return sub(add(b,q),word(1))

    def tail_domain(q):
        d=sub(e,q)
        return conjunction(less(zero,d),less(d,size),eq(mask(d,3),zero),
                           same_page(previous(q),previous(e)) if checked else "true")

    def next_cases(q):
        # d and the cursor are both modular, including when the memory
        # address or cursor wraps. A working tail must be a multiple of 4.
        d=sub(e,q)
        full=inv(less(d,size))
        short=conjunction(less(d,size),eq(mask(d,3),zero))
        more=conjunction(inv(match),inv(eq(q,e)))
        return {
            miss:(conjunction(inv(match),eq(q,e)),exit_at(q)),
            old:(conjunction(more,inv(conjunction(usable(q),disjunction(full,short)))),
                 registers(q,e,compare(e,q))),
            scalar:(conjunction(more,usable(q),short,tail_domain(q)),registers(q,e)),
            group:(conjunction(more,usable(q),full),encoded(q)),
        }

    actions={}
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        failures=[]
        def step(label,pc,entry,domain,cases,extra="false"):
            traces=walk(a,code,pc,cuts,entry)
            wrong=conjunction(domain,disjunction(extra,mismatches(traces,cases)))
            if reject:
                failures.append(wrong)
            else:
                a.check(label,wrong)
            actions[label]=summary(traces)

        # Arbitrary register entry into CMP/JNE still returns the same
        # next request or exhaustion. The page premise for such an entry
        # is recorded separately from the valid incoming edge proof.
        step("post",head[-1].address,registers(p,e),inv(match),next_cases(p))
        for j,op in enumerate(reads):
            first=j==0
            tail=j==lanes+1
            grouped=not (first or tail)
            lane=j-1
            q=add(p,word(4*lane)) if grouped else p
            state=encoded(p) if grouped else registers(p,e)
            if grouped:
                domain=conjunction(usable(p),inv(less(sub(e,p),size)))
            else:
                domain=tail_domain(p) if tail else "true"
            mem,op_key=op.operands
            arg=mem.mem
            require(mem.size==4 and not any(op.prefix) and op.addr_size==8 and
                    not arg.segment and arg.base,"unexpected read width or prefix")
            target=state.gpr[op.reg_name(arg.base)]
            if arg.index:
                target=add(target,f"(bvmul {state.gpr[op.reg_name(arg.index)]} {word(arg.scale)})")
            target=add(target,word(arg.disp))
            wrong=inv(eq(target,add(b,q)))
            if not first and checked:
                wrong=disjunction(wrong,inv(same_page(previous(p),target)),
                                  inv(same_page(previous(p),add(target,word(3)))))
            key_value=scans.needle(op,op_key)
            actual=word(key_value,32) if isinstance(key_value,int) else state.reg(key_value)
            state.flags=compare("fetched",actual,32)
            advance=add(q,four)
            paths={hit:(match,exit_at(q))}
            if first or grouped and lane==lanes-1:
                paths.update(next_cases(advance))
            elif tail:
                paths.update({
                    miss:(conjunction(inv(match),eq(advance,e)),exit_at(advance)),
                    scalar:(conjunction(inv(match),inv(eq(advance,e)),tail_domain(advance)),registers(advance,e))})
            else:
                paths[reads[j+1].address]=(conjunction(inv(match),inv(eq(advance,e))),encoded(p))
            step("head" if first else "tail" if tail else str(lane),op.address+op.size,state,
                 domain,paths,wrong)
        if reject:
            a.check("wrong",disjunction(*failures),"sat")
        return dict(answers=a.answers,paths=actions,locations=[hex(x.address) for x in reads])
