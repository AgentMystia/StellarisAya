"""Adversarial arithmetic edits, each with a proof failure and a concrete observation."""
from random import Random

import unicorn as uc

from . import band_math as m,band_paths,band_layout,blocks
from .register_machine import DIS
from .root_flow import LOOPS,require
from .split_roots import Probe


def edits(image,site,details):
    row=details[site]
    a=row["positions"]["tangent"]
    b=row["band"]
    c=row["outside"]
    code=list(DIS.disasm(image[a:a+17],a))
    main=list(DIS.disasm(image[b:c],b))
    fallback=list(DIS.disasm(image[c:c+22],c))
    head="guard_seed_fallback"
    x=m.FIRST
    def byte(op,offset,mask):
        require(0<=offset<op.size,"offset")
        return op.address+offset,bytes([op.bytes[offset]^mask])
    def bit(op,mask):
        require(op.imm_offset>0,"missing immediate")
        return byte(op,op.imm_offset,mask)
    require([i.mnemonic for i in main]==
            "jae imul shr add mov imul lea cmp lea sbb cmp sbb dec cmp sbb jmp".split(),
            "unexpected correction sequence")
    # Only changed byte spans are copied into the diagnostic emulator.
    # The two guard mutations alter cost without requiring a wrong root.
    return (
        ("lower",head,m.LO-1,byte(code[0],code[0].disp_offset,1)),
        ("upper",head,m.HI,bit(code[1],1)),
        ("bias",head,m.LO,bit(main[3],2)),
        ("fallback",head,m.BASE,byte(fallback[0],fallback[0].imm_offset+2,16)),
        ("product","square_word",m.LO+1,byte(main[5],main[5].modrm_offset,6)),
        ("sum","terminal",m.LO+x,bit(main[9],1)),
        ("root","terminal",m.LO,bit(main[11],1)),
        ("predecessor","terminal",(x+1)**2-1,(main[12].address,b"\x66\x90")),
        ("fold","terminal",(x+1)**2-1,bit(main[14],1)),
    )


def execute(image,site,info,state,edit=None):
    guest=Probe(image,site,info)
    if edit:
        pc,new=edit
        guest.vm.mem_write(blocks.B+pc,new)
    divisions=[]
    def capture(vm,address,size,_):
        divisions.append(vm.reg_read(blocks.REG["rsi"]))
    at=blocks.B+info["cached"]
    guest.vm.hook_add(uc.UC_HOOK_CODE,capture,begin=at,end=at)
    out=guest.run(state)
    require(not guest.faults and not guest.iterations and
            len(divisions)==guest.counts["cached"],"unexpected division")
    return out,divisions


def check(baseline,image,details):
    results={}
    for site in LOOPS:
        info=details[site]
        sub=results[site]={}
        mutant=bytearray(image)
        for label,obligation,n,(address,replacement) in edits(image,site,details):
            last=address+len(replacement)
            original=image[address:last]
            require(original!=replacement,"unchanged edit")
            mutant[address:last]=replacement
            try:
                band_layout.exact(mutant,site,info)
            except ValueError as error:
                require(error.args[0]=="root instruction","unexpected rejection",error.args)
            else:
                raise ValueError("missed structural change",site,label)
            result=band_paths.prove(baseline,mutant,site,info,reject=obligation)
            mutant[address:last]=original
            state=blocks.registers(Random(27144646))|{LOOPS[site][0]:n}
            left,before=execute(image,site,info,state)
            right,after=execute(image,site,info,state,(address,replacement))
            changed=[k for k in left if left[k]!=right[k]]
            if label in ("lower","upper","fallback"):
                require(before!=after,"unchanged division operands",site,label)
            else:
                require(changed,"missed terminal state",site,label)
            sub[label]=dict(at=hex(address),input=n,changed=changed,divisors=[before,after],
                            obligation=obligation,test=result["queries"][obligation])
        require(mutant==image,"unrestored control")
    return results
