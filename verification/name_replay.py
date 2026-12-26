"""Run native name installation through the merge input and conditional UI result."""
from collections import Counter
import json
from pathlib import Path
import sys

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from . import merge_chain as mc, starbase_names as sn
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import merge_chain as mc
    import starbase_names as sn

o, iv, require = mc.o, mc.iv, sn.require
OBJECT = o.ARENA+0x6000
NAMES = (o.ARENA+0x8000, o.ARENA+0x8040)
SOURCE = o.ARENA+0x8100
HOLDER = o.ARENA+0x8200
ENTRIES = o.ARENA+0x8300
SKIP = o.ARENA+0xB000
SP = o.STACK-0x808


def read(u, addr, n=8):
    return int.from_bytes(u.mem_read(addr, n), "little")


class Names(iv.Definitions):
    def __init__(self, data):
        super().__init__(data)
        u = self.u
        self.empty = o.BASE+sn.EMPTY
        self.counts = Counter()
        self.new = []
        self.freed = []
        for p in (0x455F000, 0x44F1000):
            u.mem_map(o.BASE+p, 4096, U.UC_PROT_READ)
        for table, methods in [(sn.EMPTY_VT,(0xA28520,0xA28530))]+[
                (r.table,(r.release,r.retain)) for r in sn.ROUTES]:
            u.mem_write(o.BASE+table, o.q(*(o.BASE+p for p in methods)))
        u.mem_write(self.empty, o.q(o.BASE+sn.EMPTY_VT))
        pcs = {0xA28520:"empty",sn.CHILD:"child",0x1254495:"child_update"}
        for r in sn.ROUTES:
            pcs.update({r.retain+3:"add",r.release+1:"sub", r.start+0x9f:"reload"})
        for at,label in pcs.items():
            u.hook_add(U.UC_HOOK_CODE, self.track, label, o.BASE+at, o.BASE+at)

    def track(self, u, pc, size, label):
        self.counts[label] += 1

    def libc(self, u, pc, size, user):
        if pc-o.BASE not in (0x800910,0x8000F0):
            return super().libc(u, pc, size, user)
        a,b = (u.reg_read(k) for k in o.REGS[:2])
        require(b == 64, "name alignment")
        if pc-o.BASE == 0x800910:
            require(a == 64 and len(self.new) < 2, "name allocation")
            dest = NAMES[len(self.new)]
            self.new.append(dest)
            u.reg_write(X.UC_X86_REG_RAX, dest)
        else:
            require(a in self.new and a not in self.freed and read(u,a+8,4) == 0,
                    "wrong final release")
            self.freed.append(a)
        sp = u.reg_read(X.UC_X86_REG_RSP)
        u.reg_write(X.UC_X86_REG_RIP, read(u,sp))
        u.reg_write(X.UC_X86_REG_RSP, sp+8)

    def section(self, start, end):
        u = self.u
        u.reg_write(X.UC_X86_REG_RSP, SP)
        u.emu_start(o.BASE+start, o.BASE+end, count=5000)
        require(u.reg_read(X.UC_X86_REG_RIP) == o.BASE+end and
                u.reg_read(X.UC_X86_REG_RSP) == SP, "section exit", hex(start))

    def distribute(self, route, previous):
        u = self.u
        self.counts.clear()
        tag = b"Starbase"
        u.mem_write(SOURCE+16, o.q(SOURCE+48))
        u.mem_write(SOURCE+48, tag+b"\0")
        require(self.invoke(route.name,HOLDER,SOURCE,0x1234) == HOLDER, "factory return")
        name = self.new[-1]
        require(read(u,HOLDER) == name and read(u,name) == o.BASE+route.table and
                read(u,name+8,4) == 1 and read(u,name+12,4) == 0x1234 and
                read(u,name+32) == name+48 and u.mem_read(name+48,9) == tag+b"\0",
                "factory object")
        u.mem_write(SP+16,o.q(name))
        u.reg_write(X.UC_X86_REG_R12,OBJECT)
        self.section(route.start,route.end)
        require(read(u,name+8,4) == 10 and read(u,mc.OBJ+0x5c0) == name
                and read(u,SKIP+0x5c0) == self.empty, "unique owners")
        for k in sn.SLOTS:
            require(read(u,OBJECT+k) == name and read(u,OBJECT+k-160) == o.BASE+sn.CONTENT,
                    "slot", hex(k))
        expected = Counter(child=4, child_update=1, reload=1, add=10, sub=1, empty=10)
        if previous:
            expected.update(sub=10, empty=-10)
        require(self.counts == expected, "method counts", self.counts)
        require(self.freed == self.new[:-1], "old name lifetime")
        return dict(self.counts)


def install(m, route, index):
    u = m.u
    context = u.context_save()
    m.new.clear()
    m.freed.clear()
    m.accesses.clear()
    u.reg_write(X.UC_X86_REG_RBX,OBJECT)
    m.section(route.constructor+0x392,route.constructor+0xDBC)
    for slot in sn.SLOTS:
        require(read(u,OBJECT+slot-160) == o.BASE+sn.CONTENT and
                read(u,OBJECT+slot-152) == o.BASE+sn.KEYS and
                read(u,OBJECT+slot) == m.empty, "initial slot")
    # Two references to the same child in different vectors, a repeated
    # update in the first vector, and one child which opts out.
    u.mem_write(mc.OBJ+0x5c0,o.q(m.empty))
    u.mem_write(SKIP+0x30,o.q(SOURCE))
    u.mem_write(SKIP+0x5c0,o.q(m.empty))
    u.mem_write(ENTRIES,o.q(mc.OBJ,mc.OBJ,SKIP))
    for offset,n in zip(sn.VECTORS,(3,0,0,1,0),strict=True):
        u.mem_write(OBJECT+offset,o.q(ENTRIES,n*(1+(1<<32))))
    require(all(read(u,o.ARRAY+row*176+8)==0 for row in o.ROWS),"row header")
    first = m.distribute(route,False)
    next_ = m.distribute(route,True)
    require(not m.accesses and read(u,mc.OBJ+0x520)==o.BASE+iv.BODY_VT,
            "unrelated flag or header change")
    u.context_restore(context)
    return dict(first=first, replacement=next_, owners=10, freed=len(m.freed))

def collision(m, route, delayed):
    """Violate exactly the intended slot separation in a private model.

    The load can now observe a changed bit 8 after the new name's locked
    increment. The old words are both aligned pointers to *different* live
    objects. This is deliberately not a valid starbase layout.
    """
    u = m.u
    slot = o.ARRAY + 284*176 + 168
    owner = slot-0x838
    old = (NAMES[0], NAMES[0] | 0x100)
    name = NAMES[1]
    for addr in (*old,name):
        u.mem_write(addr,o.q(o.BASE+route.table,2))
    u.mem_write(slot-160,o.q(0))
    u.mem_write(slot,o.q(old[1]))
    u.mem_write(SP+16,o.q(name))
    require(old[0] & 0x20000100 == 0x20000000 and old[1]-old[0] == 256 and
            all(p%64==0 for p in (*old,name)) and read(u,slot-160)==0, "invalid control")
    seen = []
    def publish(u, pc, size, _):
        require(read(u,name+8,4)==3 and read(u,slot)==old[1], "publication cut")
        if delayed:
            u.mem_write(slot,iv.i32(old[0]))
        seen.append(read(u,slot))
    at = o.BASE+route.start+0x9f
    # This shorter run ends inside a previously translated distributor.
    # Make the new stop PC a translation boundary in the isolated guest.
    u.ctl_remove_cache(o.BASE+route.start, o.BASE+route.end)
    handle = u.hook_add(U.UC_HOOK_CODE,publish,begin=at,end=at)
    u.reg_write(X.UC_X86_REG_R12,owner)
    m.counts.clear()
    try:
        m.section(route.start+3*45, route.start+4*45+5)
    finally:
        u.hook_del(handle)
        u.ctl_remove_cache(o.BASE+route.start, o.BASE+route.end)
    refs = [read(u,x+8,4) for x in old]
    require(seen == [old[int(not delayed)]] and read(u,slot) == name and
            refs == ([1,2] if delayed else [2,1]) and
            m.counts == Counter(reload=1,add=1,sub=1),"colliding release")
    return dict(visited=1, incremented=read(u,name+8,4), refs=refs, final_slot="new")


def verify(stock,product):
    # Tie the controlled workload to the original publication experiment.
    folder = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")
    previous = json.loads((folder/"merge-chain.json").read_text())
    require(previous["images"] == [mc.digest(stock),mc.digest(product)], "baseline images")
    cases, controls, trace = {}, {}, None
    for role,data,repair in (("stock",stock,None), ("v9",product,None), ("restored",product,stock)):
        m = mc.machine(data,repair,factory=Names)
        cases[role] = {}
        controls[role] = {}
        for route in sn.ROUTES:
            def hook(machine,index):
                nonlocal trace
                call = install(machine,route,index)
                if trace is None:
                    trace = call
                require(trace==call,"different publication prefix")
            rows = {}
            for entry in (mc.BULK, mc.DIRECT):
                rows[hex(entry)] = []
                for index in o.ROWS:
                    q = mc.pair(m,entry,index,role!="stock",role!="v9",before_clear=hook)
                    require(read(m.u,mc.OBJ+0x5c0)==NAMES[1] and read(m.u,NAMES[1]+8,4)==10,
                            "name lifetime after outer return")
                    rows[hex(entry)].append(q)
            require(rows==previous["cases"][role], "named publication changed text",role)
            cases[role][route.kind] = rows
            controls[role][route.kind] = {k:collision(m,route,later)
                for k,later in (("no_publication",False),("before_reload",True))}
        del m
    require(cases["stock"]==cases["restored"] and
            controls["stock"]==controls["v9"]==controls["restored"], "restored control")
    return dict(images=previous["images"], shared_trace=trace, cases=cases, overlap=controls["stock"],
                scope="Controlled constructor block, short string factory and post-read suffix with "
                      "guest allocation and library substitutes. Five vectors reference one child "
                      "three times and skip another. The two merge entries are invoked separately "
                      "after setup, without a native scheduling claim. The overlap control places "
                      "the fourth slot on a row and invalidates the modifier's vptr. Its staged "
                      "word update is a model input on both images, not an observed game race.")


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
