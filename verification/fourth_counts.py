"""Check every affinely repeated path in D2 using instruction boundaries of the final images."""
from collections import Counter
from hashlib import sha256
from random import Random

import unicorn as uc

from . import fourth_cases as samples,blocks,band_math as m,mutation_refinement_roots as old
from .fourth_cost_paths import START,SMALL,WIDE,RETRY,EXIT,BASE,SHORT,BIG,LONG,FAST,LAST,d
from .register_machine import code_at
from .root_flow import require


COSTS=("instructions","bytes","branches","divisions")
NARROW_EXIT=BASE+33
TAKEN=BASE+61
WIDE_EXIT=BASE+86


def measure(sequence):
    return (len(sequence),sum(i.size for i in sequence),sum(i.mnemonic.startswith("j") for i in sequence),
            sum(i.mnemonic in ("idiv","div") for i in sequence))


def plus(a,b,c=1):
    return tuple(x+c*y for x,y in zip(a,b,strict=True))


def minus(a,b):
    return plus(a,b,-1)


def affine(first,repeated):
    return minus(first,repeated),repeated


def evaluate(cost,k):
    return plus(cost[0],cost[1],k)


def check_cost(raw,image):
    # These ranges are tied to the two explicit successor proofs. A
    # sequence contains every instruction of that edge, including its Jcc.
    def sum_ranges(blob,*ranges):
        stream=list(code_at(blob,*ranges).values())
        return measure(stream)
    prefix=sum_ranges(raw,(START,d.HOOK+2))
    changed=sum_ranges(image,(START,WIDE))
    tiny=sum_ranges(raw,(START,0x1c2ba04),(SMALL,EXIT))
    signed_first=sum_ranges(raw,(RETRY,0x1c2ba3c))
    old_n=sum_ranges(raw,(RETRY,d.END),(0x1c2ba18,RETRY))
    old_w=sum_ranges(raw,(RETRY,0x1c2ba3c),(WIDE,RETRY))
    # The final iteration can have a different set of jumps than its predecessors.
    lead=plus(changed,sum_ranges(image,(BASE,SHORT)))
    one_n=plus(lead,sum_ranges(image,(SHORT,NARROW_EXIT)))
    again_n=sum_ranges(image,(SHORT,BIG))
    one_w=plus(lead,sum_ranges(image,(BIG,TAKEN),(LONG,FAST)))
    again_w=sum_ranges(image,(TAKEN,WIDE_EXIT))
    band=plus(lead,sum_ranges(image,(BIG,BASE+59),(FAST,LAST)))
    zero=(0,0,0,0)
    paths=dict(narrow=((prefix,old_n),affine(one_n,again_n),1),
               wide=((prefix,old_w),affine(one_w,again_w),16),
               direct=((prefix,old_w),(band,zero),16),
               signed=((plus(prefix,signed_first),zero),(changed,zero),0),
               tiny=((tiny,zero),(tiny,zero),0))
    # For n>=2^32 we have r>=2^16. Since y_(j+1)>=floor(y_j/2),
    # y14>=floor(n/2^15)>=2r>r. At least 16 DIVs are necessary.
    require((1<<16)**2==1<<32 and 1<<16==2*(1<<15),"minimum wide steps")
    report={}
    for k,(stock,trial,minimum) in paths.items():
        a=minus(evaluate(stock,minimum),evaluate(trial,minimum))
        b=minus(stock[1],trial[1])
        require(all(v>=0 for v in a+b),"cost regression",k,a,b)
        report[k]=dict(stock=stock,trial=trial,minimum=minimum,saving=a,increment=b)
    return report


def trace(raw,image):
    models=check_cost(raw,image)
    groups=Counter()
    totals=Counter()
    result=sha256()
    reference=samples.machine(raw)
    test=samples.machine(image)
    def decoder(blob,extra):
        code=code_at(blob,(START,d.END),(SMALL,EXIT),*([(BASE,LAST)] if extra else []))
        # Exclude the original alignment NOP after the unconditional jump.
        return code
    programs=(decoder(raw,False),decoder(image,True))
    traces=[[],[]]
    for seq,runner in zip(traces,(reference,test),strict=True):
        runner.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,seq:seq.append(pc-blocks.B),seq)
    rng=Random(27144646)
    borders={}
    for n in samples.exercises():
        state=blocks.registers(rng)|dict(rdi=n)
        left,right=traces
        left.clear()
        right.clear()
        x,y=reference.run(state),test.run(state)
        require(x==y and reference.faults==test.faults,"terminal",n)
        if n>=2:
            correct=old.terminal(n)
            require((correct is None)==bool(test.faults),"wrong exception",n)
            if correct is not None:
                require((y["rsi"],y["rax"],y["rdx"])==correct and
                        y["eflags"]&0x8d5==old.compare_flags(correct[2],correct[0]),"arithmetic",n)
        name=("tiny" if n<2 else "signed" if n>=1<<63 else "narrow" if n<1<<32 else
              "direct" if m.selected(n) else "wide")
        model=models[name]
        counts=[]
        for pcs,code,key in zip(traces,programs,("stock","trial"),strict=True):
            obs=measure([code[x] for x in pcs])
            counts.append(obs)
            k=reference.iterations
            require(k>=model["minimum"],"too few divisions",name,n,k)
            if name=="signed":
                require(WIDE in pcs,"signed entry",n)
                if key=="trial":
                    require(left[left.index(WIDE):]==right[right.index(WIDE):],"signed suffix",n)
                obs=measure([code[x] for x in pcs[:pcs.index(WIDE)]])
            require(obs==evaluate(model[key],k),"cost mismatch",n,name,obs,evaluate(model[key],k))
        a,b=counts
        require(all(t<=o for t,o in zip(b,a,strict=True)),"observed regression",n)
        require(sum(programs[1][i].mnemonic=="imul" for i in right)==2*int(name=="direct"),"extra product")
        groups[name]+=1
        totals["faults"]+=bool(test.faults)
        if n in samples.NEAR or n in (0,1,2,3,1<<32,1<<63,2**64-1):
            borders[str(n)]=dict(stock=a,trial=b)
        result.update(str((n,a,b,y["rax"],y["rsi"],y["rdx"],y["eflags"])).encode("ascii"))
    return dict(dimensions=COSTS,models=models,observed=dict(groups),totals=dict(totals),examples=borders,
                digest=result.hexdigest(),extra_multiply_by_path={"direct":2})
