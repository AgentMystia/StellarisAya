"""Distinguish width selection from data corruption in D2 admission and retries."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random

import unicorn as uc

from patcher import ORIGINAL,build,fourth_cost as second,fourth_root as first
from . import blocks,fourth_paths as d,fourth_cases as cases,fourth_cost_paths as paths
from .root_flow import require


def audit(raw,image,reference):
    # The templates are never linked into a product. Exercise altered bytes
    # only in the isolated evaluator, from the original entry through TEST.
    base=paths.BASE
    plan=(
        ("sign",d.HOOK+1,0x81,0x80,"partition",100000**2),
        ("upper_bit",base+6,0x20,0x1f,"partition",1<<31),
        ("guard",base+53,0xe0,0xe1,"partition",10110302500),
        ("narrow_dividend",base+10,0xf8,0xf0,"narrow_operands",3),
        ("wide_dividend",base+66,0xf8,0xf0,"wide_operands",1<<32),
        ("narrow_cmp",base+26,0xf2,0xd6,"narrow_step",20),
        ("wide_cmp",base+83,0xf2,0xd6,"wide_step",1<<32))
    results={}
    for name,pc,old,new,obligation,n in plan:
        require(image[pc]==old,"stale mutation",name,hex(pc))
        corrupt=image[:pc]+bytes([new])+image[pc+1:]
        reason=paths.proof(raw,corrupt,reference,negative=obligation)["queries"][obligation]
        observed=[]
        for candidate in (image,corrupt):
            target=cases.machine(candidate)
            trail=[]
            target.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,p,width,events:events.append(p-blocks.B),trail)
            final=target.run(blocks.registers(Random(27144646))|dict(rdi=n))
            sites=[d.WIDE+5,base+13,base+69]
            divisions=[v for v in trail if v in sites]
            observed.append((final,divisions))
        (a,l),(b,r)=observed
        changed=[k for k in a if a[k]!=b[k]]
        require(changed or l!=r,"control survived",name,n)
        results[name]=dict(input=n,position=hex(pc),before=old,after=new,check=reason,
                           changed=changed,divisions=[list(map(hex,s)) for s in (l,r)])
    return results


def report(stock,reference,candidate):
    raw,old,trial=[name.read_bytes() for name in (stock,reference,candidate)]
    identities=list(map(build.digest,(raw,old,trial)))
    require(__debug__ and identities==[ORIGINAL,first.PRODUCT,second.PRODUCT],"wrong images")
    good=paths.proof(raw,trial,old)
    return dict(images=identities,baseline=good["queries"],controls=audit(raw,trial,old))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    for name in ("stock","reference","candidate"):
        cli.add_argument(name,type=Path)
    print(json.dumps(report(**vars(cli.parse_args())),sort_keys=True,indent=1))
