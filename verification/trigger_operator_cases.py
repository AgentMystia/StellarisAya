"""Differential execution of the original callback evaluator and all of its numeric exits."""
from collections import Counter
from random import Random
from struct import pack

import unicorn as uc

from . import blocks, serial_vectors, trigger_operator as trial
from .root_flow import require


B,SP,REG = blocks.B,blocks.SP,blocks.REG
CALLBACK,RETURN,THROW = 0x6300000,0x6300100,0x2d7dc87
OWNER,ITEM,LIST,CHILD,TABLE = (blocks.HEAP+i*4096 for i in range(1,6))
MASK = (1<<64)-1
MIN,MAX = -(1<<63),(1<<63)-1
CODES = (-(1<<31),-1,0,1,2,466,467,468,469,969,970,971,972,973,1062,1063,1064,(1<<31)-1)
VALUES = ((MIN,MAX),(MAX,MIN),(MIN,MIN),(-1,1),(0,0),(1,0),(1<<40,0),(0,1<<40))
POPS = {468:0x2d7dc3b,1063:0x2d7dc65,467:0x2d7dc75,971:0x2d7dc7d,972:0x2d7dc85}


def expected(code,x,y):
    return int({1:x==y,467:x>y,468:x<y,971:x>=y,972:x<=y,1063:x!=y}.get(code,False))


class Query:
    def __init__(self,data):
        site = ("operator",trial.ENTRY,trial.END,trial.END,THROW)
        self.guest = g = serial_vectors.guest(data,{"operator":site})
        self.vm = vm = g.uc
        vm.mem_protect(blocks.HEAP,blocks.END-blocks.HEAP,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        vm.mem_map(B+CALLBACK,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        vm.mem_write(B+CALLBACK,b"\xc3")
        for address,value in ((ITEM,TABLE),(ITEM+0x78,LIST),(LIST,CHILD),(CHILD,TABLE),
                              (TABLE+0xd8,B+CALLBACK),(TABLE+0x10,B+CALLBACK)):
            vm.mem_write(address,blocks.q(value))
        g.exits = [B+RETURN,B+THROW]
        vm.ctl_set_exits(g.exits)
        vm.hook_add(uc.UC_HOOK_CODE,self.respond,begin=B+CALLBACK,end=B+CALLBACK)
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.memory)

    def state(self):
        return {k:self.vm.reg_read(r) for k,r in REG.items()}

    def memory(self,vm,kind,addr,width,value,context):
        if kind==uc.UC_MEM_READ:
            try:
                value = int.from_bytes(vm.mem_read(addr,width),"little")
            except uc.UcError:
                value = None
        else:
            value &= (1<<(8*width))-1
        self.events.append((vm.reg_read(REG["rip"]),kind,addr,width,value))

    def respond(self,vm,pc,size,context):
        regs = self.state()
        self.calls.append((regs,bytes(vm.mem_read(regs["rsp"],8))))
        vm.reg_write(REG["rax"],self.left&MASK)
        if self.commit:
            code,right,mode = self.commit
            vm.mem_write(OWNER+0x6c,pack("<i",code))
            vm.mem_write(OWNER+0xd0,pack("<qB",right,mode))

    def execute(self,pc,regs):
        self.calls = []
        self.events = []
        self.guest.enter = B+pc
        self.guest.trace.clear()
        try:
            stop = self.guest.run(regs)
        except RuntimeError as e:
            require(isinstance(e.__cause__,uc.UcError) and e.__cause__.errno==uc.UC_ERR_READ_UNMAPPED,
                    "unexpected exception",str(e))
            stop = None
        accesses = (list(self.guest.trace),self.events)
        return stop,self.state(),accesses,self.calls,bytes(self.vm.mem_read(SP-96,112))

    def full(self,code,left,right,mode=0,*,commit=None,missing=False,absent=False):
        self.commit,self.left = commit,left
        base = blocks.HEAP-0x70 if missing else OWNER
        if not missing:
            self.vm.mem_write(base+0x6c,pack("<i",code))
        self.vm.mem_write(base+0xc0,blocks.q(0 if absent else ITEM))
        self.vm.mem_write(base+0xd0,pack("<qB",right,mode))
        self.vm.mem_write(SP-96,b"\xa5"*112)
        self.vm.mem_write(SP-8,blocks.q(B+RETURN))
        regs = blocks.registers(Random(27144646))
        regs.update(rdi=base,rsp=SP-8,eflags=0xed7)
        return self.execute(trial.ENTRY,regs)

    def fault(self,code,left,right,ret):
        regs = blocks.registers(Random(27144646))
        regs.update(rax=0,rcx=left&MASK,rdx=right&MASK,rsi=code&0xffffffff,rsp=blocks.END-8*ret)
        self.vm.mem_write(blocks.END-8,blocks.q(0xbee0))
        return self.execute(trial.START,regs)


def compare(machines):
    totals = Counter()
    def same(method,*args,**kwargs):
        rows = [getattr(g,method)(*args,**kwargs) for g in machines]
        require(all(v==rows[0] for v in rows),"different execution",method,args,kwargs)
        return rows[0]
    for code in CODES:
        for left,right in VALUES:
            wanted = expected(code,left,right)
            for publish in (False,True):
                args = (1,left,17) if publish else (code,left,right)
                commit = (code,right,0) if publish else None
                stop,regs,_,calls,_ = same("full",*args,commit=commit)
                require(stop==RETURN and regs["rax"]==wanted and regs["rsp"]==SP and len(calls)==1
                        and calls[0][0]["rdi"]==CHILD and calls[0][1]==blocks.q(B+0x2d7dc00),"numeric result")
                totals["published" if publish else "numeric"]+=1
            for ret in (0,1):
                stop,regs,_,calls,_ = same("fault",code,left,right,ret)
                require(stop is None and not calls and regs["rip"]==B+POPS.get(code,0x2d7dbea)+ret
                        and regs["rax"]==wanted,"stack exception",code)
                totals["ret_fault" if ret else "pop_fault"]+=1
    for mode in (1,2,255):
        for left,right in VALUES:
            stop,regs,_,calls,_ = same("full",971,left,right,mode)
            wanted = ((left&MASK)&~255)|int((left&255)==(right&255)) if mode==1 else left&MASK
            target = 0x2d7dbd4 if mode==1 else RETURN
            require(stop==RETURN and regs["rax"]==wanted and len(calls)==1 and calls[0][1]==blocks.q(B+target),
                    "alternative mode",mode)
            totals["boolean" if mode==1 else "tail"]+=1
    for mode in (0,1):
        x = same("full",970,0,0,mode,commit=(971,1,1-mode))
        require(x[0]==THROW,"changed tag lost")
        totals["throw_entry"]+=1
    x = same("full",971,0,0,missing=True)
    require(x[0] is None and x[1]["rip"]==B+0x2d7dc13,"code read fault")
    totals["load_fault"]+=1
    x = same("full",971,0,0,absent=True)
    require(x[0]==RETURN and not x[3] and not x[1]["rax"],"null shortcut")
    totals["null"]+=1
    return totals


def mutants(raw):
    control = Query(raw)
    out = {}
    for key,(payload,code) in trial.MUTANTS.items():
        subject = Query(trial.edited(raw,payload))
        x,y = (q.full(code,0,0) for q in (control,subject))
        require(x[0]==y[0]==RETURN and x[1]["rax"]!=y[1]["rax"],"undetected edit",key)
        out[key] = dict(code=code,original=x[1]["rax"],mutated=y[1]["rax"])
    return out
