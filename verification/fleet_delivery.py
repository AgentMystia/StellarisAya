"""A complete original submission call and first consumer, with specified virtual callbacks."""
from argparse import ArgumentParser
import json
from pathlib import Path

import unicorn as uc
from unicorn import x86_const as reg

from patcher import ORIGINAL,V25RA,build
from . import random_event_fixture as sim
from .fleet_sequence import at,LIMIT,check_code
from .root_flow import require


START,STOP=0x1ad6efa,0x1ad6f10
CONSUMER=0x1ad6f0c
BOOL,NOP=0x2d83ec0,0x2d95132
MODES=("accept","full","blocked","declined","rewrite")
COUNTERS=tuple(sorted({0,1,2,3,4,5,6,7,8,9,10,99,0x7fffffff,0x80000000,LIMIT-1,LIMIT}))
OBJECT=sim.HEAP
CURRENT=OBJECT+0x4000
SUBMITTED=OBJECT+0x5000
CLIENT=OBJECT+0x6000
METHODS=OBJECT+0x7000
QUEUE=OBJECT+0x8000


def model(mode,old,n):
    require(mode in MODES and old in COUNTERS and 0<=n<=99 and (mode=="full")== (n==99),"fixture")
    number,saved=at(old,0)
    accepted=mode in ("accept","rewrite") and n<99
    allocated=n<99
    returned=(number if mode=="accept" else number^1) if accepted else LIMIT
    events=["current"]
    if allocated:
        events.extend(("counter","number"))
        if mode!="blocked":
            events.append("test")
    if accepted:
        events.extend(("append","size","submitted","current"))
    else:
        events.append("discard")
    events.append("client")
    return dict(events=events,number=returned if accepted else number if allocated else LIMIT,
                counter=saved if allocated else old,queued=n+int(accepted),result=returned)


class Trial(sim.Guest):
    def __init__(self,data):
        super().__init__(data)
        require(data[BOOL:BOOL+7]==bytes.fromhex("8a8710020000c3") and data[NOP]==0xc3,"callback fixture")
        self.watch(BOOL,self.boolean)
        self.watch(NOP,self.empty)
        self.watch(CONSUMER,self.consume)
        self.hooks.append(self.uc.hook_add(uc.UC_HOOK_MEM_WRITE,self.store,
                          begin=OBJECT,end=QUEUE+0x3ff))
        self.hooks.append(self.uc.hook_add(uc.UC_HOOK_CODE,self.program))
        self.write(METHODS+8,sim.q(sim.BASE+NOP))
        self.write(METHODS+0x40,sim.q(sim.BASE+BOOL,sim.BASE+BOOL,sim.BASE+NOP))
        self.write(CURRENT,sim.q(METHODS))
        self.write(SUBMITTED,sim.q(METHODS))
        self.write(CURRENT+0x210,b"\x01")
        self.write(OBJECT+0x2c8,sim.q(CURRENT))
        self.write(OBJECT+0x2d8,sim.q(QUEUE)+sim.pack(100))

    def program(self,vm,pc,width,_):
        self.trace.append(pc-sim.BASE)

    def boolean(self,vm,pc,width,_):
        target=vm.reg_read(reg.UC_X86_REG_RDI)
        require(target in (CURRENT,SUBMITTED),"boolean target")
        if target==SUBMITTED:
            require(vm.reg_read(reg.UC_X86_REG_RSI)==OBJECT and vm.reg_read(reg.UC_X86_REG_RDX)==0,
                    "test inputs")
        self.events.append("current" if target==CURRENT else "test")

    def empty(self,vm,pc,width,_):
        require(vm.reg_read(reg.UC_X86_REG_RDI)==SUBMITTED,"submitted object")
        caller=self.get(vm.reg_read(reg.UC_X86_REG_RSP))-sim.BASE
        if caller==0x1a8ae44:
            require(self.get(QUEUE+8*self.n)==SUBMITTED and self.get(OBJECT+0x2e4,4)==self.n+1,"append order")
            self.events.append("submitted")
            if self.mode=="rewrite":
                self.write(SUBMITTED+0x12,sim.pack(self.get(SUBMITTED+0x12,4)^1))
        else:
            require(caller in (0x1a8ae94,0x1a8ade0),"discard site")
            self.events.append("discard")

    def store(self,vm,kind,where,width,value,_):
        allowed={OBJECT+0x1254:"counter",SUBMITTED+0x12:"number",QUEUE+8*self.n:"append",
                 OBJECT+0x2e4:"size",CLIENT+0x18:"client"}
        require(where in allowed and width==(8 if allowed[where]=="append" else 4),"unexpected field",hex(where))
        self.events.append(allowed[where])

    def consume(self,vm,pc,width,_):
        require(vm.reg_read(reg.UC_X86_REG_R14)==CLIENT and vm.reg_read(reg.UC_X86_REG_RSP)==sim.FRAME,
                "consumer continuation")
        self.returned=vm.reg_read(reg.UC_X86_REG_RAX)

    def exercise(self,mode,old,n):
        self.mode,self.n=mode,n
        self.write(OBJECT+0x1254,sim.pack(old))
        self.write(OBJECT+0x2e4,sim.pack(n))
        self.write(OBJECT+0x32c,sim.pack(12 if mode=="blocked" else 0))
        self.write(OBJECT+0x1338,sim.pack(7))
        self.write(OBJECT+0x1344,sim.pack(100))
        self.write(SUBMITTED+0x12,sim.pack(LIMIT))
        self.write(SUBMITTED+0x210,bytes([mode!="declined"]))
        self.write(CLIENT+0x18,sim.pack(12345678))
        prefix=sim.q(*[CURRENT]*n)
        self.write(QUEUE,prefix+bytes(8))
        self.events=[]
        self.trace=[]
        self.returned=None
        vm=self.uc
        vm.context_restore(self.old)
        for r,v in ((reg.UC_X86_REG_RBX,OBJECT),(reg.UC_X86_REG_R14,CLIENT),(reg.UC_X86_REG_R15,SUBMITTED),
                    (reg.UC_X86_REG_RSP,sim.FRAME)):
            vm.reg_write(r,v)
        self.run(START,sim.BASE+STOP)
        actual=dict(events=self.events,number=self.get(SUBMITTED+0x12,4),counter=self.get(OBJECT+0x1254,4),
                    queued=self.get(OBJECT+0x2e4,4),result=self.get(CLIENT+0x18,4))
        require(self.returned==actual["result"] and not self.imports and
                bytes(vm.mem_read(QUEUE,8*n))==prefix,"consumer value or earlier entries")
        require(actual==model(mode,old,n),"call result",mode,old,n,actual)
        return actual,list(self.trace)


def verify(raw,product):
    require(build.digest(raw)==ORIGINAL and build.digest(product)==V25RA,"identity")
    ranges=((START,STOP),(0x1a8acf0,0x1a8b033),(0x1ac14b0,0x1ac1652))
    require(all(raw[a:b]==product[a:b] for a,b in ranges),"changed delivery code")
    require(check_code(raw)==check_code(product),"different allocation")
    result=[]
    for data in (raw,product):
        with Trial(data) as f:
            cases=[(mode,n,old,*f.exercise(mode,old,n)) for n in (0,1,37,98,99)
                   for mode in MODES if (mode=="full")== (n==99) for old in COUNTERS]
        result.append(cases)
    require(result[0]==result[1],"event or instruction mismatch")
    return dict(original=ORIGINAL,product=V25RA,per_product=len(cases),counters=list(COUNTERS),
                scope="caller through immediate store with synthetic callbacks, private queue with spare room",
                trace=build.digest(json.dumps(cases,sort_keys=True,separators=(",",":")).encode()),
                answers={str(old):{k:model(k,old,99 if k=="full" else 0) for k in MODES}
                         for old in (3,5,LIMIT-1,LIMIT)})


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("trial",type=Path)
    arg=p.parse_args()
    print(json.dumps(verify(arg.stock.read_bytes(),arg.trial.read_bytes()),sort_keys=True,indent=1))
