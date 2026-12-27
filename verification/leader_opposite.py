"""Exercise the first refusal in the leader trait predicate, before later conditions."""
from itertools import product
from struct import pack

import unicorn as uc
from unicorn import x86_const as reg

from patcher import build
from . import random_event_fixture as sim
from .root_flow import require


ENTRY=0x123caf0
FURTHER=0x123cb77
SAME=0x123cbe4
OPPOSITE=0x123cbf9
REASONS={"opposite":b"is_opposite_of","existing":b"already_exists"}
SP=sim.TOP-0x10008
GPR=("RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP",*(f"R{i}" for i in range(8,16)),"EFLAGS")
REG={k:getattr(reg,"UC_X86_REG_"+k) for k in GPR}
SAVED=("RBX","RBP","R12","R13","R14","R15")


def first(items):
    """Scan the current trait's own opposite list before checking pointer equality."""
    for j,(same,keys) in enumerate(items):
        for i,match in enumerate(keys):
            if match:
                return "opposite",j,i
        if same:
            return "existing",j,None
    return "next",None,None


def patterns():
    shapes=((False,()),(False,(0,)),(False,(0,0,1,0,0)),(False,(1,1)),(True,()))
    yield ()
    for n in range(1,4):
        yield from product(shapes,repeat=n)
    # One and the same object must expose the same list on repeated references.
    yield ((True,(1,)),)
    yield ((True,(0,)),(False,(1,)))
    yield ((False,(0,1)),(True,(0,)))
    yield ((False,(0,)*256+(1,)),)
    yield ((False,(0,)*256),)


class Predicate(sim.Guest):
    def __init__(self,raw):
        super().__init__(raw)
        self.person=self.alloc(0x920)
        self.target=self.alloc(0x300)
        self.other=self.alloc(0x300)
        self.output=self.alloc(0x48)
        self.rows=self.alloc(16*8)
        self.values=[self.alloc(0x300) for _ in range(16)]
        self.lists=[self.alloc(0x900) for _ in range(16)]
        self.stop=[]
        self.reads=[]
        def cut(cpu,pc,size,_):
            self.stop.append(pc-sim.BASE)
            if pc==sim.BASE+FURTHER:
                cpu.emu_stop()
        for pc in (FURTHER,SAME,OPPOSITE):
            self.watch(pc,cut)
        def access(cpu,kind,address,width,value,_):
            self.reads.append((kind,address,width))
        self.hooks.append(self.uc.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,access,
                                          begin=sim.HEAP,end=sim.HEAP+0x1fffff))

    def put_list(self,items):
        require(len(items)<=16,"too many traits")
        target_lists={tuple(k) for same,k in items if same}
        require(len(target_lists)<=1,"inconsistent same object")
        self.write(self.person+0x8f8,sim.q(self.rows)+sim.pack(len(items),len(items)))
        for j,(same,keys) in enumerate(items):
            require(len(keys)<=258,"opposite list too long")
            addr=self.target if same else self.values[j]
            row=self.lists[next(i for i,(is_same,_) in enumerate(items) if is_same) if same else j]
            self.write(self.rows+8*j,sim.q(addr))
            self.write(addr+0x2a0,sim.q(row)+sim.pack(len(keys),len(keys)))
            if keys:
                self.write(row,sim.q(*(self.target if v else self.other for v in keys)))

    def addresses(self,items,path,pos,column):
        rd=uc.UC_MEM_READ
        events=[(rd,self.person+0x904,4)]
        if items:
            events.append((rd,self.person+0x8f8,8))
        for j,(same,keys) in enumerate(items):
            addr=self.target if same else self.values[j]
            events.extend(((rd,self.rows+8*j,8),(rd,addr+0x2ac,4)))
            if keys:
                events.append((rd,addr+0x2a0,8))
                visits=column+1 if pos==j and path=="opposite" else len(keys)
                events.extend((rd,self.lists[j]+8*i,8) for i in range(visits))
            if pos==j:
                break
        return events

    def execute(self,items,explain):
        u=self.uc
        u.context_restore(self.old)
        self.put_list(items)
        self.write(self.output,sim.q(0,0,self.output+0x20,0)+bytes(32))
        self.write(SP,sim.q(sim.STOP))
        incoming={k:0x7ff010000000+i for i,k in enumerate(SAVED)}
        for name,v in incoming.items():
            u.reg_write(REG[name],v)
        u.reg_write(REG["RSP"],SP)
        u.reg_write(REG["RDI"],self.target)
        u.reg_write(REG["RSI"],self.person)
        u.reg_write(REG["RDX"],self.output if explain else 0)
        self.reads.clear()
        self.imports.clear()
        self.stop.clear()
        u.emu_start(sim.BASE+ENTRY,sim.STOP,count=100000)
        path,pos,column=first(items)
        expected={"opposite":OPPOSITE,"existing":SAME,"next":FURTHER}[path]
        require(self.stop==[expected],"wrong first outcome",self.stop,path)
        current={k:u.reg_read(v) for k,v in REG.items()}
        filtered=[(k,a,w) for k,a,w in self.reads if not self.output<=a<self.output+64]
        require(filtered==self.addresses(items,path,pos,column),"lookup order",items)
        if path=="next":
            require(u.reg_read(reg.UC_X86_REG_RIP)==sim.BASE+FURTHER and current["RSP"]==SP-24 and
                    current["RBX"]==self.target and current["R15"]==self.person,"wrong continuation")
        else:
            require(u.reg_read(reg.UC_X86_REG_RIP)==sim.STOP and current["RSP"]==SP+8 and
                    current["RAX"]==0 and all(current[k]==v for k,v in incoming.items()),"refusal frame")
        text=REASONS.get(path,b"") if explain else b""
        require(self.get(self.output+0x10)==self.output+0x20 and self.get(self.output+24)==len(text)
                and bytes(u.mem_read(self.output+32,len(text)+1))==text+b"\0","reason")
        require(self.imports==({"strlen":1,"memcpy":1} if text else {}),"string operations",self.imports)
        trace=b"".join(pack("<IQI",*row) for row in self.reads)
        return dict(path=path,row=pos,column=column,detail=explain,events=len(self.reads),
                    result=build.digest(sim.q(*current.values())+text),access=build.digest(trace))


def run(raw,scenarios):
    with Predicate(raw) as vm:
        trials=[vm.execute(rows,explain) for rows in patterns() for explain in (False,True)]
        leaders=[[vm.execute(rows,True) for rows in group] for group in scenarios]
    return trials,leaders


def counterexamples(raw):
    """Catch wrong first-hit, reversed lookup, and eager reuse of a prior classification."""
    opposite=((False,(0,0,1,0,0)),)
    a=opposite+((True,()),)
    b=tuple(reversed(a))
    with Predicate(raw) as vm:
        # Reuse precisely the same synthetic addresses while changing the
        # current trait's list, with the target's list empty in both calls.
        cold=vm.execute(((False,(0,0,0,0,0)),),True)
        hot=vm.execute(opposite,True)
        first_wrong=vm.execute(a,True)
        second_wrong=vm.execute(b,True)
        self_opposite=vm.execute(((True,(1,)),),True)
    require(cold["path"]=="next" and hot["path"]==first_wrong["path"]==
            self_opposite["path"]=="opposite" and second_wrong["path"]=="existing",
            "missing predicate order control")
    return dict(same_objects=[cold,hot],swapped=[first_wrong,second_wrong],within_row=self_opposite)
