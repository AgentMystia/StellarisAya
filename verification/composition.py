"""Replay successive native modifier operations, including growth and ownership.

Run both ELFs on the same bounded object graph. Only the external allocator,
memcpy and the synthetic object's callbacks use fixtures. The actual game
controls the decision to grow, the size, the moves and the commit order.
"""
from collections import Counter
import random
import struct
import unicorn as U
from unicorn import x86_const as X86

if __package__:
    from .blocks import B, END, REG, SP, Guest, patch, q, registers
else:
    from blocks import B, END, REG, SP, Guest, patch, q, registers

BASE = END + 0x1000
DEST = BASE
SOURCE = BASE + 0x100
VT = BASE + 0x200
NAME = BASE + 0x300
TABLE = END + 0x10000
POOL = END + 0x30000
STUBS = 0x6000000
FREE, EMPTY, CLONE, RETAIN = (STUBS+off for off in (0,16,32,48))
RETURN = B + STUBS + 64
CALLEE = ('rbx','rbp','r12','r13','r14','r15')
SITES = ('combine','scale','append','extract','filter','mark_merge','mark_scale','merge_append')
MAX = (1 << 64) - 1


class Machine:
    def __init__(self, image):
        self.g = Guest(image)
        u = self.g.uc
        self.g.exits = [RETURN]
        u.ctl_set_exits(self.g.exits)
        u.mem_map(TABLE, 0x10000)
        u.mem_map(POOL, 0x20000)
        u.mem_map(B+0x47C7000, 4096, U.UC_PROT_READ)
        u.mem_write(B+0x47C7538, q(TABLE))
        u.mem_map(B+0x382A000, 4096, U.UC_PROT_READ)
        # This read-only page is file-backed at the same offset in both ELFs.
        u.mem_write(B+0x382A000, image[0x382A000:0x382B000])
        u.mem_map(B+0x801000, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
        # Put fixture virtual methods outside every game text page.
        u.mem_map(B+STUBS, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
        for pc in (0x802200,0x801EB0,FREE,EMPTY,CLONE,RETAIN):
            u.mem_write(B+pc,b'\xc3')
            u.hook_add(U.UC_HOOK_CODE,self.callback,begin=B+pc,end=B+pc)
        self.reached = set()
        self.shrink = None
        for name in SITES:
            pc = B + patch.SITES[name][1]
            u.hook_add(U.UC_HOOK_CODE,self.visit,name,begin=pc,end=pc)

    def visit(self, _u, _pc, _size, name):
        self.reached.add(name)

    def callback(self, u, pc, _size, _data):
        assert u.reg_read(REG['rsp']) % 16 == 8 and not u.reg_read(REG['eflags']) & 0x400
        a,b,n = (u.reg_read(REG[k]) for k in ('rdi','rsi','rdx'))
        pc -= B
        # Compare visible state *at* call boundaries too. Two different
        # commit orders may produce identical bytes by the time we return.
        self.observed.append(self.snapshot())
        if self.clobber:
            # Force the callers to use their own spills after external calls.
            for i,key in enumerate(('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11')):
                u.reg_write(REG[key],0xCCCCCCCC00000000 | i)
            for i in range(16):
                u.reg_write(X86.UC_X86_REG_XMM0+i, (1<<128)-1-i)
        if pc == 0x802200:
            if self.shrink and u.mem_read(u.reg_read(REG["rsp"]),8) == q(B+0xA2ADBA):
                # A synthetic reentrant allocator reduces only the advertised
                # key capacity while allocating the row buffer. Both arrays
                # are empty, with all bytes of the original allocation live.
                assert u.mem_read(DEST+0x18,8) == q(self.shrink)
                u.mem_write(DEST+0x18,q(self.shrink-1))
                self.log.append(("limit",self.shrink-1))
                self.shrink = None
            addr = self.cursor
            self.cursor += ((a+15) & -16) + 16
            assert a > 0 and self.cursor <= POOL+0x20000
            self.guards.append((addr+a, self.cursor-addr-a))
            self.log.append(('new', a, addr))
            u.reg_write(REG['rax'],addr)
        elif pc == 0x801EB0:
            assert n <= 16384 and POOL <= a and a+n <= self.cursor
            self.log.append(('copy',a,b,n))
            if n:
                u.mem_write(a,bytes(u.mem_read(b,n)))
            u.reg_write(REG['rax'],a)
        elif pc == FREE:
            self.log.append(('free',a,bytes(u.mem_read(a+8,16))))
        elif pc == EMPTY:
            self.log.append(('empty',a))
            u.reg_write(REG['rax'],0)
        else:
            self.log.append(('clone',a) if pc==CLONE else ('retain',a,b))
            u.reg_write(REG['rax'],a)

    def reset(self, initial, definitions, clobber):
        self.cursor = POOL
        self.guards = []
        self.clobber = clobber
        self.log = []
        self.observed = []
        self.g.uc.mem_write(BASE,initial)
        self.g.uc.mem_write(TABLE,definitions)
        self.g.uc.mem_write(POOL,b'\xA5'*0x20000)

    def snapshot(self):
        u = self.g.uc
        return (u.mem_read(BASE,0xB000), u.mem_read(TABLE,0x10000),
                u.mem_read(POOL,self.cursor-POOL))

    def step(self, pc, regs, arg):
        g = self.g
        g.enter = B+pc
        u = g.uc
        u.mem_write(SP-8,q(RETURN)+q(arg))
        g.run(regs)
        assert u.reg_read(REG['rsp'])==SP
        assert not u.reg_read(REG['eflags']) & 0x400
        assert all(u.reg_read(REG[k])==regs[k] for k in CALLEE)
        for addr,size in self.guards:
            assert u.mem_read(addr,size)==b'\xA5'*size, ('allocation overrun',addr,size)
        a,na,ia = struct.unpack('<QII',u.mem_read(DEST+0x10,16))
        b,nb,ib = struct.unpack('<QII',u.mem_read(DEST+0x38,16))
        assert ia == ib and ia <= min(na, nb)
        assert u.mem_read(a,4*ia) == b''.join(
            v for v, in struct.iter_unpack('<8x4s4x', u.mem_read(b,16*ib)))
        result = (*self.snapshot(), tuple(self.log), tuple(self.observed))
        self.observed.clear()
        return result


class Difference(AssertionError):
    """A cross-image difference, distinct from a malformed test fixture."""


def replay(original, candidate, count=256, seed=9281, *, omit_release=False):
    rng = random.Random(seed)
    ref, test = Machine(original), Machine(candidate)
    if omit_release:
        # Simulate a leak invisible to comparison of the final arrays alone.
        # This alters only an emulator page, never either file.
        assert candidate[0xA2B2A9:0xA2B2AC] == bytes.fromhex('ff5020')
        test.g.uc.mem_write(B+0xA2B2A9,b'\x90'*3)
    stats = Counter()
    lengths = (0,1,3,4,5,7,8,9,15,16,17,31,32,33,64,65,127,129,203)
    values = (0,1,-1,99999,100000,-100001,3037000499,-3037000500,2**63-1,-2**63)
    for i in range(count):
        n = lengths[i%len(lengths)]
        initial = bytearray(rng.randbytes(0xB000))
        defs = bytearray(rng.randbytes(0x10000))
        for k in range(256):
            flags = (1,2,3,4,0xffffffff)[k%5]
            if i%4==1 and k%7==0:
                flags = 0
            struct.pack_into('<I',defs,k*176+0x9c,flags)
            struct.pack_into('<I',defs,k*176+0xa8,rng.getrandbits(32) & ~(1<<29))
        def put(offset,fmt,*args):
            struct.pack_into('<'+fmt, initial, offset,*args)
        for slot,method in [(8,CLONE),(0x20,FREE),(0x48,EMPTY),(0x58,RETAIN)]:
            put(VT-BASE+slot,'Q',B+method)
        put(NAME-BASE,'QQ',NAME+8,VT)
        for offset in (0,0x100):
            for pos in (0,8,0x30,0x88):
                put(offset+pos,'Q',VT)
            put(offset+0xa0,'QIII',NAME+8,1 if i%3 else 0,0xffffffff,0)
            put(offset+0x90,'QII',BASE+0x500+offset*2,12,0)
        capacity = (0, n//2, n, n+4, 256)[(i//len(lengths))%5]
        put(0x10,'QII',BASE+0x1000,capacity,0)
        put(0x38,'QII',BASE+0x2000,capacity,0)
        put(0x110,'QII',BASE+0x4000,n,n)
        put(0x138,'QII',BASE+0x5000,n,n)
        for j in range(n):
            k = rng.randrange(256) if i%3 else j%17
            put(0x4000+4*j,'I',k)
            put(0x5000+16*j,'qI',rng.choice(values),k)
        if i == 2 and not omit_release:
            # The ordinary ordered loop covers all masks in a reserved
            # vector. Drive its non-reserved boundary through the *real*
            # scalar extraction, insertion and final growth before reset.
            regs = dict(rdi=DEST,rsi=SOURCE,rsp=SP-8,rdx=100000,rcx=0xffffffff,r8=0)
            values_at_call = []
            for machine in (ref,test):
                machine.reset(bytes(initial),bytes(defs),True)
                machine.shrink = n
                state = registers(random.Random(0xA2ADBA))
                state.update(regs)
                values_at_call.append(machine.step(0xA2ACB0,state,0))
                assert machine.shrink is None and ("limit",n-1) in machine.log
                assert {"filter","extract","append"} <= machine.reached
            if values_at_call[0] != values_at_call[1]:
                raise Difference(seed,i,"capacity callback")
            stats["reentrant_capacity"] += 1
        for machine in (ref,test):
            machine.reset(bytes(initial),bytes(defs),bool(i%2))
        # First merge into spare or exhausted capacity, repeat to hit
        # existing keys, copy a subset, repopulate, then scale and copy.
        ops = [(0xA37C90,100000,0xffffffff,0), (0xA37C90,100000,3,0),
               (0xA2ACB0,100000,0xffffffff,0), (0xA2ACB0,100000,1,2),
               (0xA37C90,rng.choice(values),0xffffffff,0),
               (0xA37C90,-100000,7,4), (0xA2ACB0,3037000500,0xffffffff,0)]
        # Also enter the copy routine with an empty destination so it has
        # to grow its own arrays instead of reusing space from the merge.
        if i%4 in (2,3):
            ops[0],ops[2] = ops[2],ops[0]
        for j,(pc,mul,include,exclude) in enumerate(ops):
            regs = registers(rng)
            regs.update(rdi=DEST,rsi=SOURCE,rsp=SP-8)
            if pc==0xA37C90:
                regs.update(rdx=0xABCDE,rcx=mul & MAX,r8=include,r9=exclude)
            else:
                regs.update(rdx=mul & MAX,rcx=include,r8=exclude)
            arg = NAME if j%2 else 0
            cursor = ref.cursor
            a = ref.step(pc,regs,arg)
            b = test.step(pc,regs,arg)
            if a!=b:
                fields = ('objects','definitions','pool','callbacks','at_call')
                diff = [key for key,x,y in zip(fields,a,b,strict=True) if x!=y]
                raise Difference(seed,i,j,n,hex(pc),diff)
            if ref.cursor != cursor:
                stats['copy_growth' if pc==0xA2ACB0 else 'merge_growth'] += 1
            stats['operations'] += 1
        stats.update(row[0] for row in ref.log)
    assert stats['new'] and stats['copy'] and stats['clone'] and stats['retain']
    assert stats['copy_growth'] and stats['merge_growth']
    for machine in (ref,test):
        missing = set(SITES) - machine.reached
        if missing:
            raise AssertionError(('unreached entry points',sorted(missing)))
    return dict(stats)


def verify(original, candidate, count=256, seed=9281):
    totals = replay(original, candidate, count, seed)
    print('modifier chains', count, 'seed', seed, totals, flush=True)
    try:
        replay(original, candidate, 24, 9281, omit_release=True)
    except Difference as error:
        if error.args[-1] != ['callbacks','at_call']:
            raise
        print('detected omitted release with identical array and definition bytes')
    else:
        raise AssertionError('missing release went undetected')
    return totals
