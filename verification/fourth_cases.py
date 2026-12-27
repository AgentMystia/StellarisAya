"""Directly exercise the fourth root, including the original division faults."""
from collections import Counter
from hashlib import sha256
from random import Random
from struct import pack
from unittest.mock import patch

import unicorn as uc

from . import blocks,mutation_refinement_roots as original,band_math as m
from . import fourth_paths as d,tangent_faults
from .root_flow import require


MASK=2**64-1
NEAR=(9990002485,9990002500,10110302498,10110302500)


def machine(image):
    with patch.object(original,"LOOPS",dict(root_d=d.SITE)):
        return original.Run(image,"root_d")


def exercises():
    values=set(original.examples())|set(tangent_faults.witnesses())|set(NEAR)|set(range(40))
    for t,lo,hi in m.bins():
        sq=t*t
        for x in (lo,hi,sq,sq-1,sq+t):
            values.update((x-1,x,x+1))
    for k in range(0,64,4):
        for n in (m.LO,m.HI-1):
            values.update({n^(1<<k),(n+(1<<k))&MASK})
    rng=Random(462)
    values.update(rng.getrandbits(64) for _ in range(768))
    return sorted(values)


def run(raw,image):
    a=machine(raw)
    b=machine(image)
    rng=Random(27144646)
    calls=[[],[]]
    for index,vm in enumerate([a.vm,b.vm]):
        vm.hook_add(uc.UC_HOOK_CODE,lambda mem,pc,size,seq:seq.append(pc-blocks.B),calls[index])
    output=sha256()
    inputs=exercises()
    totals=Counter()
    cases={}
    for n in inputs:
        before,later=calls
        before.clear()
        later.clear()
        state=blocks.registers(rng)|dict(rdi=n)
        x,y=a.run(state),b.run(state)
        require(x==y and a.faults==b.faults,"different machine result",n)
        token="tiny" if n<2 else "direct" if m.selected(n) else "fault" if a.faults else "fallback"
        totals[token]+=1
        require((d.ENTRY in later)==(n>=2) and (d.SQUARE in later)==(token=="direct"),
                "wrong branch",n)
        if token=="tiny":
            require(before==later and y["rsi"]==n and y["rax"]==state["rax"] and
                    y["rdx"]==state["rdx"],"changed small route")
        elif token=="direct":
            require(not b.iterations and a.iterations>=17 and
                    (y["rsi"],y["rax"],y["rdx"])==m.result(n)==original.terminal(n) and
                    len(later)==27,"wrong closed form",n,len(later))
        else:
            require(a.iterations==b.iterations>0 and before[:5]==later[:5] and
                    before[5:]==later[9:] and len(later)==len(before)+4,"different old loop",n)
        if n>=2:
            model=original.terminal(n)
            require((model is None)==bool(a.faults),"exception type",n)
            if model is not None:
                require((y["rsi"],y["rax"],y["rdx"])==model and
                        (y["eflags"]&0x8d5)==original.compare_flags(model[2],model[0]),"model",n)
        output.update(pack("<6Q",n,y["rax"],y["rsi"],y["rdx"],y["eflags"],y["rip"]-blocks.B))
        if n in NEAR:
            cases[str(n)]=dict(type=token,stock_instructions=len(before),trial_instructions=len(later),
                               stock_divisions=a.iterations,trial_divisions=b.iterations)
    return dict(sizes=dict(totals),inputs=len(inputs),states=output.hexdigest(),boundary=cases)


def damage(raw,image):
    # Each change must be detectable in the predicate proof and concretely.
    plan=(("include_endpoint",15,1,"dispatch",m.HI),("seed",30,1,"dispatch",10000000000),
          ("square",46,1,"square",10000000000),("sum",58,1,"terminal",10000000000),
          ("root",63,1,"terminal",10000000000),("round",70,1,"terminal",10000000000),
          ("order",77,0x24,"terminal",100000**2-1))
    control=machine(raw)
    rng=Random(9281)
    records={}
    for name,location,mask,section,n in plan:
        wrong=bytearray(image)
        wrong[d.ENTRY+location]^=mask
        bad=bytes(wrong)
        query=d.prove(raw,bad,reject=section)["queries"][section]
        trial=machine(bad)
        state=blocks.registers(rng)|dict(rdi=n)
        left,right=control.run(state),trial.run(state)
        keys=[r for r in left if left[r]!=right[r]]
        path_error=bool(m.selected(n))!=(trial.iterations==0)
        require(keys or path_error,"silent damage",name,n)
        records[name]=dict(check=query,input=n,offset=location,xor=mask,changed=keys,path=path_error)
    return records
