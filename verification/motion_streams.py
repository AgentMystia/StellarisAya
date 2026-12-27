"""Serve both pairs of Motion operands separately, compare all aligned machine observations."""
from argparse import ArgumentParser
from collections import Counter
from contextlib import nullcontext
from hashlib import sha256
from itertools import product
from pathlib import Path
import json

from capstone import CS_GRP_CALL

from benchmarks import band_trig as math,band_trig_check as args,trig_fourth2_trace as live
from patcher import ORIGINAL,angle_product,build
from . import blocks,motion_parent as parent,movement,motion_total as counts
from .motion_linked import Recorder
from .register_machine import DIS
from .root_flow import require


PAIR=math.QUARTER
VECTORS={
    "zero":(0,-PAIR), "one":(0,1-PAIR), "two":(1,1-PAIR), "nine":(3,-PAIR),
    "fold":(0,0), "max":(PAIR,0), "wrap":(9223372036854640087,)*2,
    "before":(math.FIRST_WRAP-1,)*2, "after":(math.FIRST_WRAP,)*2,
    "limits":(-math.SIGN,math.SIGN-1),
}
PRICE=(-42,-146,-8,0,0,6,2,0,0)


def row(site,n):
    change=counts.delta(site.upper(),n)
    return counts.add(PRICE,change+(0,0,-counts.counts(n)[1] if n>=math.WORD else 0,0))


class Supply:
    def supply(self,vm,pc,size):
        if self.pending is not None:
            address,data,after=self.pending
            require(pc==after,"diverted operand read")
            vm.mem_write(address,data)
            self.pending=None
        if pc in args.GATES.values():
            self.entered.append(pc)
        if pc not in args.INPUT:
            return
        i=len(self.taken)
        site="b" if i<2 else "c"
        pointer=movement.OBJECT+0xb10 if site=="b" else movement.ANGLE
        require(i<4 and self.entered[-1]==args.GATES[site] and i//2+1==len(self.entered)
                and pc==args.INPUT[i%2] and vm.reg_read(blocks.REG["rdi"])==pointer,
                "out-of-order read",site,i,hex(pc))
        value=self.words[i]
        self.pending=pointer,bytes(vm.mem_read(pointer,8)),pc+size
        vm.mem_write(pointer,blocks.q(value%math.MOD))
        self.taken.append((pc,pointer,8,value))

    def dual(self,item,first,second):
        self.d_state=None
        self.d_jump=self.d_ops=self.ops=0
        self.d_divisions=[0,0]
        self.d_history=[]
        self.words=first+second
        self.taken=[]
        self.entered=[]
        self.inject=True
        self.pending=None
        result=self.run(item,reference=True)
        require(self.pending is self.d_state is None and len(self.entered)==2 and
                len(self.taken)==4,"incomplete pair sequence",self.entered,first,second)
        seen=[(e[1],e[2],e[3],int.from_bytes(e[4],"little",signed=True))
              for e in self.events if e[0]=="read" and e[1] in args.INPUT]
        require(self.taken==seen and sum(e[0]=="wave" for e in self.events)==4,"missing operand")
        return result


class Reference(Supply,live.old.Complete):
    pass


class Product(Supply,live.D2):
    pass


def observe(out,tag,sample,engine,recorder,result,call_pcs):
    """Local JSONL only. Preserve data and register observations without instruction bytes."""
    events=[(e[0],e[1],len(e[2])) if e[0]=="instruction" else e for e in engine.events]
    require(events[-1][0]=="return","incomplete trace",tag)
    calls=[]
    for pc,after in zip(recorder.visits,recorder.visits[1:]):
        if pc not in call_pcs:
            op=next(DIS.disasm(engine.code[pc:pc+15],pc,count=1))
            call_pcs[pc]=op.group(CS_GRP_CALL)
        if call_pcs[pc]:
            calls.append((pc,after))
    row=dict(tag=tag,input=sample["input"],tick=sample["tick"],operands=engine.taken,
             roots=engine.events_five,calls=calls,events=events,faults=[],result=result)
    out.write(json.dumps(row,default=bytes.hex,separators=(",",":"))+"\n")


def audit(stock,image,observations=None):
    require(build.digest(stock)==ORIGINAL and build.digest(image)==angle_product.PRODUCT,"program")
    sample=parent.legacy(stock,64,9281)[1]
    a=Reference(stock,"O",None)
    b=Product(image,"W",None)
    old,new=Recorder(stock),Recorder(image)
    old.bind(a.vm)
    new.bind(b.vm)
    controls={}
    results={}
    grouped=Counter()
    call_pcs={}
    for name1,name2 in product(VECTORS,repeat=2):
        tag=name1+"/"+name2
        x,y=VECTORS[name1],VECTORS[name2]
        old.visits.clear()
        new.visits.clear()
        left=a.dual(sample,x,y)
        right=b.dual(sample,x,y)
        changed=parent.first_difference(a.events,b.events)
        require(left==right and a.snapshots==b.snapshots and changed is None,
                "different observations",tag,changed)
        arguments=math.pair(*x),math.pair(*y)
        active=[(k,n) for k,n in zip("bc",arguments,strict=True) if n]
        for vm in a,b:
            require([(k,n) for k,n,_,_ in vm.events_five]==active,"different root inputs",tag)
        actual=counts.diff(old.counts(),new.counts())
        expected=counts.add(*(row(k,n) for k,n in zip("bc",arguments,strict=True)))
        require(actual==expected,"unaccounted operation",tag,actual,expected)
        grouped["".join(k for k,n in active) or "-"]+=1
        results[tag]=dict(arguments=arguments,delta=actual,output=parent.fingerprint(left),
                          events=len(a.events),history=sha256(repr(a.events).encode()).hexdigest())
        if observations is not None:
            observe(observations,tag,sample,a,old,left,call_pcs)
        if tag=="two/nine":
            for title,one,two in (("repeat1",(x[0],)*2,y),("repeat2",x,(y[0],)*2),("swap",y,x)):
                wrong=b.dual(sample,one,two)
                difference=parent.first_difference(a.events,b.events)
                require(difference is not None,"missed negative control",title)
                pos=next(i for i,(e,t) in enumerate(zip(a.events,b.events)) if e!=t)
                require(a.events[pos][0]==b.events[pos][0]=="read" and a.events[pos][1] in args.INPUT,
                        "first disagreement outside read",title)
                controls[title]=dict(index=pos,pc=hex(a.events[pos][1]),same_output=wrong["output"]==left["output"])
    return dict(stock=ORIGINAL,candidate=angle_product.PRODUCT,template=parent.fingerprint(sample),
                vectors=VECTORS,results=results,groups=grouped,controls=controls)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    for label in ("stock","image"):
        parser.add_argument(label,type=Path)
    parser.add_argument("--observations",type=Path,help="write original observations to a new local JSONL file")
    params=parser.parse_args()
    with (params.observations.open("x") if params.observations else nullcontext()) as out:
        report=audit(params.stock.read_bytes(),params.image.read_bytes(),out)
    print(json.dumps(report,sort_keys=True,indent=1))
