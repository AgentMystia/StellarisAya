"""Execute the enclosing coordinate calculation, including all three root sites.

Use real native helpers for angle normalization, trigonometry, integer
division and coordinate writes. The engine database and configuration
are bounded fixtures. No math or result is supplied by the test.
"""
from collections import Counter
import random
import struct

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from .blocks import B, END, REG, SP, Guest, patch, q, registers
else:
    from blocks import B, END, REG, SP, Guest, patch, q, registers


ENTRY = 0x1C2B850
RETURN = B + 0x6100000
OBJECT = END + 0x1000
POINT = OBJECT + 0x2000
ANGLE = OBJECT + 0x2100
VECTOR = OBJECT + 0x2200
FACTOR = OBJECT + 0x2300
DB = OBJECT + 0x3000
ROW = DB + 0x100
SYSTEM = DB + 0x200
INVALID = DB + 0x300
CALLEE = ("rbx","rbp","r12","r13","r14","r15")
ROOTS = ("root_a","root_b","root_c")
EXITS = (0x1C2C74C,0x1C2BCE9,0x1C2CCC4)


class Motion:
    def __init__(self, image, perturb=None):
        self.guest = Guest(image)
        g = self.guest
        g.enter = B + ENTRY
        g.exits = [RETURN]
        u = g.uc
        u.ctl_set_exits(g.exits)
        u.mem_map(RETURN, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
        # Only the exact text and read-only pages containing reachable code
        # or constants. An unexpected callback faults at an unmapped address.
        # Guest maps the entry and root pages from the same image.
        for page in (0x1C2D000, 0x9D7000, 0x3492000,
                     0x13BC000, 0x13BD000, 0x3AF7000):
            flags = U.UC_PROT_READ if page==0x3AF7000 else U.UC_PROT_READ | U.UC_PROT_EXEC
            u.mem_map(B+page, 4096, flags)
            u.mem_write(B+page, image[page:page+4096])
        u.mem_map(B+0x4AC1000, 4096, U.UC_PROT_READ)
        u.mem_map(B+0x4B0E000, 4096, U.UC_PROT_READ)
        u.mem_write(B+0x4AC2270, q(DB)+q(INVALID))
        self.hits = Counter()
        for name in ROOTS:
            pc = B + patch.SITES[name][1]
            u.hook_add(U.UC_HOOK_CODE,self.visit,name,begin=pc,end=pc)
        if perturb:
            pc = B + EXITS[ROOTS.index(perturb)]
            u.hook_add(U.UC_HOOK_CODE,self.corrupt,perturb,begin=pc,end=pc)

    def corrupt(self, u, _pc, _size, name):
        if self.hits[name]:
            u.reg_write(REG["rsi"],u.reg_read(REG["rsi"])+1000)

    def visit(self, _u, _pc, _size, name):
        self.hits[name] += 1

    def run(self, initial, state, enabled, period):
        self.hits.clear()
        u = self.guest.uc
        u.mem_write(OBJECT,initial)
        u.mem_write(B+0x4AC1937,bytes([enabled]))
        u.mem_write(B+0x4B0EFF8,q(period))
        u.mem_write(SP-8,q(RETURN))
        u.reg_write(X.UC_X86_REG_MXCSR, 0x1F80)
        self.guest.run(state)
        assert u.reg_read(REG["rsp"]) == SP
        assert all(u.reg_read(REG[r]) == state[r] for r in CALLEE)
        return u.mem_read(OBJECT,len(initial)), u.reg_read(X.UC_X86_REG_MXCSR)


def replay(original, candidate, count, seed, perturb=None):
    rng = random.Random(seed)
    pair = (Motion(original),Motion(candidate,perturb))
    totals = Counter()
    for i in range(count):
        initial = bytearray(rng.randbytes(0x4000))
        def put(addr,fmt,*args):
            struct.pack_into("<"+fmt,initial,addr-OBJECT,*args)
        put(DB+0x18,"QI",ROW,1)
        put(ROW+8,"Q",SYSTEM)
        put(SYSTEM+8,"I",0)
        put(INVALID+8,"I",0xFFFFFFFF)
        x,y = (rng.randint(-20000000,20000000) for _ in range(2))
        dx,dy = (rng.randint(-12000000,12000000) for _ in range(2))
        if i%5==0:
            dx = (0,1,-1,99999,100000,100001,300000,400000)[(i//5)%8]
            dy = 0
        # Existing, fully initialized planar points (no height lookup).
        for point,a,b in ((OBJECT+0xAA8,x,y),(POINT,x+dx,y+dy)):
            put(point+8,"qqqIBB",a,b,0,i%2,0,0)
        put(OBJECT+0xB20,"q",rng.randint(-628400,628400))
        put(OBJECT+0x8D8,"qq",rng.randint(1,500000),rng.randint(1,500000))
        put(OBJECT+0x1038,"q",0 if i%3 else rng.randint(1,500000))
        put(ANGLE,"q",rng.randint(-628400,628400))
        put(VECTOR,"qq",rng.randint(-500000,500000),rng.randint(-500000,500000))
        put(FACTOR,"q",rng.randint(0,500000))
        state = registers(rng)
        state.update(rdi=OBJECT,rsi=POINT,rdx=ANGLE,rcx=VECTOR,r8=FACTOR,rsp=SP-8)
        args = bytes(initial),state,int(i%11==0),(0,1,100000)[(i//3)%3]
        a,b = (m.run(*args) for m in pair)
        if perturb and a[0]!=b[0] and pair[1].hits[perturb]:
            return i
        if a != b:
            raise AssertionError(("coordinate calculation",seed,i,dx,dy))
        if not perturb:
            assert pair[0].hits == pair[1].hits
        totals.update(pair[0].hits)
    if perturb:
        raise AssertionError(("missed incorrect coordinate",perturb))
    assert set(totals)==set(ROOTS), totals
    return dict(totals)


def verify(original, candidate, count=512, seed=9281):
    totals = replay(original,candidate,count,seed)
    print("native coordinate calculation",count,seed,totals,flush=True)
    damaged = {name:replay(original,candidate,256,9281,name) for name in ROOTS}
    print("wrong roots detected in parent output",damaged,flush=True)
    return totals
