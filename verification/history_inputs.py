"""Replay the original path planner on a synthetic graph, through order construction."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from patcher import ORIGINAL
from .route_word import (REG, R, STK, END, COUNTRY, SYSTEM, VT, FLEET, EMPTY, ARR,
                         MAPPED, SERVICES, Test, require, uc)

FRAMES = {
    0x191bd20:0x191d009, 0x193a5e0:0x193a72b, 0x193a730:0x193a817,
    0x193a820:0x193a96b, 0x193a970:0x193ac43, 0x193ac50:0x193aefd,
    0x193af00:0x193b1b1, 0x193b1c0:0x193b34e, 0x193b350:0x193b623,
    0x19487e0:0x19487f3, 0x194f060:0x194f0b3, 0x194f0c0:0x194ff44,
    0x1951160:0x19511fc,
    0x193b630:0x193bb07, 0x193bb10:0x193bce2, 0x193bcf0:0x193bdc2,
    0x193bdd0:0x193bf0e, 0x1928110:0x192819e, 0x19281a0:0x1928262,
    0x192e040:0x192e15b, 0x192e7d0:0x192e7ec, 0x192da50:0x192db4a,
    0x192db50:0x192db75, 0x191e070:0x191e20b, 0x1b17c80:0x1b17cf6,
    0x141b4b0:0x141b513, 0x192d9c0:0x192da4c,
    0x1928810:0x1928a90, 0x1928a90:0x19292ef, 0x1928270:0x19285e1,
}
PLAN, PLAYER_FLEET, TARGET, PLANET, INDEX = (0x6100000, 0x6101000, 0x6103000, 0x6104000, 0x6105000)
SOURCE, DEST, OTHER, ARENA = (0x6108000, 0x610a000, 0x610c000, 0x6180000)
BASE = STK-0x188
SLOT = BASE+0x68
VIRTUAL = END+64
POWER = 2523904
CALLS = {
    VIRTUAL:COUNTRY, 0x1846930:COUNTRY, 0x1aab6a0:0, 0x1aa69b0:SOURCE,
    0x801f30:0, 0x802200:0, 0x800400:0, 0x801660:0, 0x8002b0:0,
    0x14b87e0:1, 0x1a856b0:0, 0x1af0ad0:1, 0x1aab4f0:100,
    0x14f4bf0:1, 0x14f4a90:0, 0x1754650:PLANET, 0x113d650:COUNTRY,
    0x801eb0:0, 0x801c20:0, 0x1ab0a40:0,
}


class Planner(Test):
    def __init__(self, raw, word, leaves=12):
        super().__init__(raw)
        u = self.u
        mapped = {start for start, stop, perm in u.mem_regions()}
        pages = {p & -4096 for p in CALLS}
        for a,b in FRAMES.items():
            pages.update(range(a & -4096,b,4096))
        for page in pages:
            if page in mapped:
                continue
            u.mem_map(page,4096,5)
            u.mem_write(page,b'\xcc'*4096)
        for a,b in FRAMES.items():
            u.mem_write(a,raw[a:b])
        for pc in CALLS:
            u.mem_write(pc,b'\xc3')
        for page in (0x3925000,0x3af7000,0x382a000):
            u.mem_map(page,4096,1)
            u.mem_write(page,raw[page:page+4096])
        for page in (0x4ac2000,0x4b2e000,0x47c5000):
            u.mem_map(page,4096,3)
        for page in (0x45c9000,0x4546000):
            u.mem_map(page,4096,1)
            u.mem_write(page,raw[page-4096:page])
        u.mem_map(0x6100000,0x100000,3)
        u.mem_map(STK-4104-0x10000,0x10000,3)
        self.put(0x4b2e8c0,1,1)
        self.put(0x4b2e89c,255,1)
        self.put(PLAN+8,PLAN+0x200)
        self.put(PLAN+0x200,VT)
        self.put(VT+0x38,VIRTUAL)
        self.put(PLAN+0xc8,PLAN+0x400)
        self.put(PLAN+0xd4,1,4)
        self.put(PLAN+0x400,PLAN+0x500)
        self.put(PLAN+0x548,PLAN+0x600)
        self.put(PLAN+0x554,1,4)
        self.put(PLAN+0x600,1,4)
        self.put(0x4ac2270,INDEX)
        self.put(INDEX+0x18,INDEX+0x100)
        self.put(INDEX+0x20,507,4)
        self.put(INDEX+0x24,506,4)
        self.put(COUNTRY+0x20,16777225,4)
        self.put(0x4ac32c8,EMPTY)
        self.put(PLAYER_FLEET+0x30,352,4)
        self.put(PLAYER_FLEET+0x5d8,506,4)
        self.put(TARGET+0x30,1,4)
        self.put(TARGET+0x5d8,46,4)
        db = self.get(0x4ac3128)
        self.put(db+0x20,2,4)
        self.put(db+0x218,TARGET)
        self.put(ARR+0x200+24+12,3,4)
        self.put(MAPPED+8,3,4)
        self.put(SLOT,word,4)
        leaves = {n:OTHER+n*0x2000 for n in range(leaves)}
        self.node(SOURCE,506,[29,*leaves])
        self.node(SYSTEM,29,[506,46])
        self.node(DEST,46,[29])
        for n,node in leaves.items():
            self.node(node,n,[506])
        self.position = ARENA
        self.trace,self.calls,self.writes,self.loads = [],[],[],[]
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.watch,begin=SLOT,end=SLOT+3)

    def get(self, at, n=8):
        return int.from_bytes(self.u.mem_read(at,n),'little')

    def node(self, address, number, edges):
        self.put(address+8,number,4)
        self.put(address+0x650,address+0x1800)
        self.put(address+0x65c,len(edges),4)
        self.put(INDEX+0x108+number*16,address)
        for i,n in enumerate(edges):
            self.put(address+0x1808+i*32,n,4)

    def watch(self,u,kind,addr,size,value,_):
        pc=u.reg_read(R.UC_X86_REG_RIP)
        if kind==uc.UC_MEM_WRITE:
            self.writes.append((hex(pc),size,value))
        elif size>1:
            self.loads.append((hex(pc),size,self.get(addr,size)))

    def instruction(self,u,pc,size,_):
        self.trace.append(pc)
        if pc==0x191cac1:
            length=self.get(BASE+0xa4,4)
            addresses=self.get(BASE+0x98)
            self.path=[self.get(self.get(addresses+i*8)+8,4) for i in range(length)]
        if pc==0x191e121:
            obj=u.reg_read(REG['RDI'])
            inner=self.get(obj+0x28)
            self.order=(self.get(obj+0x20,4),self.get(obj+0x24,4),hex(self.get(inner)),self.get(inner+0x24,4))
            u.emu_stop()
            return
        if pc not in SERVICES and pc not in CALLS:
            return
        self.calls.append(pc)
        dest = u.reg_read(REG['RDI'])
        value = SERVICES.get(pc,CALLS.get(pc))
        if pc in (0x801f30,0x802200,0x801c20):
            value = self.position
            self.position += (dest+15)&-16
            require(self.position<0x6200000,'allocation size')
        elif pc in (0x1aab6a0, 0x1a856b0, 0x1aab7a0):
            self.put(dest, POWER+int(pc==0x1aab7a0))
            value=dest
        elif pc==0x8002b0:
            u.mem_write(dest,bytes(u.reg_read(REG['RDX'])))
            value=dest
        elif pc==0x801eb0:
            u.mem_write(dest,bytes(u.mem_read(u.reg_read(REG['RSI']),u.reg_read(REG['RDX']))))
            value=dest
        elif pc==END+48:
            value=int(dest==FLEET)
        u.reg_write(REG['RAX'],value)

    def execute(self):
        u=self.u
        self.path=None
        self.order=None
        u.reg_write(REG['RDI'],PLAN)
        u.reg_write(REG['RSI'],PLAYER_FLEET)
        u.reg_write(REG['RSP'],STK)
        u.emu_start(0x191bd20,END,count=300000)
        require(u.reg_read(R.UC_X86_REG_RIP) in (0x191e121,END),'planner did not return')
        return self.path,self.order


def replay(image, leaves, word):
    """Keep each external answer fixed. Stop before validation or order submission."""
    actor = Planner(image, word, leaves)
    path, order = actor.execute()
    return dict(path=path, order=order, trace=actor.trace, calls=actor.calls,
                writes=actor.writes, reads=actor.loads)


def verify(stock, trial):
    require(sha256(stock).hexdigest() == ORIGINAL, "expected Linux build 27144646")
    cases = []
    for leaves, low in ((0,5), (8,6), (12,7)):
        for word in (0x11112200, 0x91112200):
            a = replay(stock, leaves, word)
            b = replay(trial, leaves, word)
            require(a == b, f"same input changed the plan at {leaves} leaves, {word:#x}")
            require(a["writes"] == [("0x191bdbb", 1, 0)] +
                    [("0x193b238", 1, i) for i in range(5, low+1)], "different table growth")
            require(a["reads"] and set(a["reads"]) == {("0x194f888", 4, word|low)},
                    "different planner parameter")
            expect = ([46,29,506], (16777225,352,"0x45d1ad8",1)) if word < 1<<31 else ([],None)
            require((a["path"], a["order"]) == expect, "missing stock split")
            cases.append(dict(systems=leaves+3, input=hex(word), query=hex(word|low), path=a["path"],
                              order=a["order"], steps=len(a["trace"]), calls=len(a["calls"]),
                              reads=len(a["reads"])))
    return dict(stock=ORIGINAL, product=sha256(trial).hexdigest(), cases=cases)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("trial", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(), args.trial.read_bytes()), indent=1))
