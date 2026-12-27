"""Prove the next read, hit, miss or page return from each linked word access."""
from capstone.x86_const import X86_OP_REG

from patcher.flag_page import HEAD,EDGE,MISS,HIT,RELAY,HELPER
from .countdown import memory,add,sub,Frame
from .register_machine import (State,Arena,code_at,smt,compare,conjunction as both,disjunction as either,
                               inv,mismatches,summary,walk,word)
from .page_scan_paths import eq,less,mask,same_page
from .root_flow import require


def twice(x):
    return add(x,x)


def instructions(image,width,miss=MISS):
    return code_at(image,(HEAD,miss),(RELAY,RELAY+5),(HELPER,HELPER+width))


class PrefixFrame(Frame):
    def copy(self):
        return PrefixFrame(dict(self.gpr),dict(self.flags),self.shift)

    def execute(self,arena,op):
        if op.mnemonic=="cmp" and op.bytes[0]==0x3c and op.size==2:
            self.flags=compare(smt.extract(self.gpr["rax"],8),word(op.bytes[1],8),8)
            self.shift=None
            return
        super().execute(arena,op)


def prove(image,width,lanes,*,reject=False,threshold=None):
    require(lanes in (4,8,16),"width")
    miss=MISS if threshold is None else 0x2d7f302
    frame=State if threshold is None else PrefixFrame
    code=instructions(image,width,miss)
    reads=[i for i in code.values() if memory(i)]
    require(len(reads)==lanes+2 and reads[0].address==HEAD and code[miss-2].mnemonic=="jne" and
            code[RELAY].mnemonic=="jmp","word cuts")
    stops={i.address for i in reads}|{HIT,miss}
    group,scalar=reads[1].address,reads[-1].address
    p,e,b="rax","rcx","rdx"
    zero,one,size,span=map(word,(0,1,lanes,lanes*2))
    key=smt.extract("rbx",16)
    matched=eq("fetched",key)
    drained=compare(zero,zero)

    def address(q):
        return add(b,twice(q))

    def prior(q):
        return sub(address(q),one)

    def final(q):
        return add(prior(q),span)

    def resident(q):
        return same_page(prior(q),final(q))

    def model(q,flags=None,*,grouped=False):
        registers=State.entry().gpr
        registers[p]=q
        if grouped:
            registers[b]=final(q)
            registers[e]=sub(sub(e,q),size)
        return frame(registers,flags or {})

    def tail(q):
        return both(less(zero,sub(e,q)),less(sub(e,q),size),same_page(prior(q),prior(e)))

    def bulk(q):
        return both(resident(q),inv(less(sub(e,q),size)))

    def next_cases(q,first):
        more=both(inv(matched),inv(eq(q,e)))
        if first and threshold is not None:
            skipped=less(smt.extract(q,8),word(threshold,8))
            enter=both(more,inv(skipped))
            return {miss:(both(inv(matched),eq(q,e)),model(q,drained)),
                    HEAD:(both(more,either(skipped,inv(resident(q)))),model(q,compare(e,q))),
                    group:(both(enter,bulk(q)),model(q,grouped=True)),
                    scalar:(both(enter,resident(q),tail(q)),model(q))}
        return {miss:(both(inv(matched),eq(q,e)),model(q,drained)),
                HEAD:(both(more,inv(resident(q))),model(q,compare(e,q))),
                group:(both(more,bulk(q)),model(q,grouped=True)),
                scalar:(both(more,resident(q),tail(q)),model(q))}

    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        results={}
        reached=set(stops)-{HIT,miss}
        failures=[]
        def run(label,start,state,domain,cases,error="false"):
            paths=walk(a,code,start,stops,state)
            for path in paths:
                reached.update(path.trace)
            wrong=both(domain,either(error,mismatches(paths,cases)))
            if reject:
                failures.append(wrong)
            else:
                a.check(label,wrong)
            results[label]=summary(paths)

        # The address guard is an untrusted, linked implementation. The
        # specification compares full page numbers, including at wrap.
        if not reject:
            a.check("guard",inv(eq(resident(p),inv(eq(mask(final(p),4096-2*lanes),zero)))))
            a.check("alignment",inv(eq(mask(address(p),1),mask(address(add(p,one)),1))))
            a.check("predecessor",inv(eq(prior(add(p,one)),add(address(p),one))))
        for i,op in enumerate(reads):
            head=i==0
            end=i==lanes+1
            packed=not (head or end)
            j=i-1
            q=add(p,word(j)) if packed else p
            after=add(q,one)
            entry=model(p,grouped=packed)
            domain=bulk(p) if packed else tail(p) if end else "true"
            mem,needle=op.operands
            arg=mem.mem
            require(op.addr_size==8 and not arg.segment and arg.base and mem.size==2 and
                    [k for k in op.prefix if k]==[0x66] and needle.type==X86_OP_REG and
                    needle.size==2 and op.reg_name(needle.reg)=="bx","word load")
            actual=add(entry.gpr[op.reg_name(arg.base)],word(arg.disp))
            if arg.index:
                index=entry.gpr[op.reg_name(arg.index)]
                actual=add(actual,f"(bvmul {index} {word(arg.scale)})")
            wrong=inv(eq(actual,address(q)))
            if not head:
                wrong=either(wrong,inv(same_page(prior(p),actual)),inv(same_page(prior(p),add(actual,one))))
            entry.flags=compare("fetched",smt.extract(entry.gpr["rbx"],16),16)
            cases={HIT:(matched,model(q,drained))}
            if head or packed and j==lanes-1:
                cases.update(next_cases(after,head))
            elif end:
                cases.update({miss:(both(inv(matched),eq(after,e)),model(after,drained)),
                              scalar:(both(inv(matched),tail(after)),model(after))})
            else:
                cases[reads[i+1].address]=(both(inv(matched),inv(eq(after,e))),model(p,grouped=True))
            run("head" if head else "tail" if end else str(j),op.address+op.size,entry,domain,cases,wrong)
        if reject:
            a.check("wrong",either(*failures),"sat")
        else:
            require(reached==code.keys(),"unanalysed instructions",code.keys()-reached)
        return dict(queries=a.answers,paths=results,locations=[hex(i.address) for i in reads],
                    instructions=len(code),reached=len(reached))
