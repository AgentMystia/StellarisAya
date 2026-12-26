"""Exercise the validator on the actual relocated read-only virtual tables."""
import random
import struct

if __package__:
    from patcher import trigger_slots as slots
    from .blocks import B, END, HEAP, REG, SP, q, registers
else:
    import trigger_slots as slots
    from blocks import B, END, HEAP, REG, SP, q, registers


def run(raw, guests):
    tables = slots.candidates(raw)
    proven = {v: fn for v, fn in tables.items() if fn and raw[fn:fn+3]==b'\x31\xc0\xc3'}
    selected = {v+slots.FIRST for v in slots.generate(raw) if v!=slots.EMPTY}
    assert len(selected)==122 and len(proven)==137 and selected<=proven.keys()
    rng = random.Random(27144646)
    for g in guests:
        u = g.uc
        low = slots.FIRST & -4096
        u.mem_map(B+low,slots.LIMIT-low,1)
        pages = {fn & -4096 for fn in proven.values()}
        for page in sorted(pages):
            if not any(lo<=B+page<=hi for lo,hi,_ in u.mem_regions()):
                u.mem_map(B+page,4096,5)
                u.mem_write(B+page,raw[page:page+4096])
        for address, getter in proven.items():
            u.mem_write(B+address+0x78,q(B+getter))
            u.mem_write(B+address+0xc0,q(B+0x1249a50))
        g.enter = B+0x1248f82
    obj = HEAP+0x2000
    # The stock code and both paths run to the actual trigger call. Only
    # the constant zero getters have an unconditional, side-effect-free result.
    for ptr in proven:
        state = registers(rng)
        state.update(rbx=obj,r14=HEAP+0x3000,r15=0)
        expected = []
        for g in guests:
            g.uc.mem_write(obj,q(B+ptr))
            g.uc.mem_write(SP,q(0))
            g.exits = [B+0x1248f9e]
            g.uc.ctl_set_exits(g.exits)
            ip = g.run(state)
            values = [g.uc.reg_read(REG[k]) for k in 'rax rdi rsi rbp rbx rsp r12 r13 r14 r15'.split()]
            expected.append((ip,values))
        assert expected[0] == expected[-1], hex(ptr)

    # Check dispatch alone for every supported trigger table and near
    # aliases. Never call the non-constant getters on fabricated objects.
    test = guests[-1]
    test.exits = [B+0x1248f88, B+0x1248f9b]
    test.uc.ctl_set_exits(test.exits)
    test.uc.ctl_remove_cache(B+0x1248f00,B+0x1249000)  # the previous pass ran through these addresses
    trials = list(tables) + [v+d for v in selected for d in (1,-1,1<<32,-(1<<32))]
    for ptr in trials:
        for active in (0,1):
            state = registers(rng)
            state.update(rbx=obj,r14=HEAP+0x3000,r15=active)
            test.uc.mem_write(obj,q(B+ptr))
            test.uc.mem_write(SP,q(active))
            ip = test.run(state)
            assert ip == (0x1248f9b if not active and ptr in selected else 0x1248f88), (hex(ptr),hex(ip),active, ptr in selected)
            assert test.uc.reg_read(REG['rax'])==B+ptr and test.uc.reg_read(REG['rdi'])==obj
    print('actual zero-mask calls',len(proven),'dispatch checks',len(trials)*2,flush=True)


def logical(raw, guests, count, seed):
    """Run the original AND and OR bodies through return or profiler setup.

    The callback records each visited child and the context written by
    the AND parent. Its low byte includes noncanonical true values.
    """
    rng = random.Random(seed)
    parent, context = END+0x1000, END+0x2000
    children, results = END+0x3000, END+0x6000
    fallback = HEAP+0x800
    handler = B+0xA28580
    tables = slots.candidates(raw)
    zeros = [p for p,fn in tables.items() if fn and raw[fn:fn+3]==b'\x31\xc0\xc3']
    assert len(zeros)==137
    for g in guests:
        u = g.uc
        u.mem_map(B+0x551B000,4096,1)
        low = slots.FIRST & -4096
        u.mem_map(B+low,slots.LIMIT-low,1)
        for page in sorted({tables[v]&-4096 for v in zeros}):
            if not any(lo<=B+page<=hi for lo,hi,_ in u.mem_regions()):
                u.mem_map(B+page,4096,5)
                u.mem_write(B+page,raw[page:page+4096])
        for address in zeros:
            u.mem_write(B+address+0x10,q(B+0x1248f30))
            u.mem_write(B+address+0x78,q(B+tables[address]))
            u.mem_write(B+address+0xc0,q(B+0x1249a50))
            u.mem_write(B+address+0x20,q(handler))
        # The custom entry increments a separate count before recording its call.
        u.mem_write(fallback+0x10,q(handler-3))
        u.mem_write(handler-3,bytes.fromhex(
            'ff 46 34'                 # ++scope.custom
            '8b 46 30'                 # index
            '48 89 7c c6 40'           # visit[index] = this
            '48 8b 57 28'              # child.context
            '48 89 94 c6 00 01 00 00'  # contexts[index]
            'ff 46 30'                 # ++scope.visits
            '0f b6 47 30 c3'))          # return test byte
        g.exits = [B+0x107627b,B+0x1248f52]
        u.ctl_set_exits(g.exits)
    for i in range(count+2*len(zeros)):
        size = 1 if i<2*len(zeros) else rng.randrange(18)
        vector = END-size*8
        state = registers(rng)
        state.update(rdi=parent,rsi=results,rsp=SP-8)
        profiling = i>=2*len(zeros) and i%11==0
        initial = bytearray(0x90)
        struct.pack_into('<Q', initial, 0x78, vector)
        struct.pack_into('<I', initial, 0x84, size)
        if i>=2*len(zeros):
            initial[8] = int(i%9==0)
            struct.pack_into('<Q',initial,0x28,context if i%7==0 else 0)
        objects = bytearray(size*0x100)
        for j in range(size):
            if i<2*len(zeros):
                pointer = B+zeros[i//2]
            elif rng.randrange(5):
                pointer = B+rng.choice(zeros)
            else:
                pointer = fallback
            struct.pack_into('<Q',objects,j*0x100,pointer)
            objects[j*0x100+0x30] = rng.choice([0,0,0,1,1,2,255])
        observed = []
        for g in guests:
            g.enter = B+(0x124ae10 if i%2==0 else 0x2d753c0)
            u = g.uc
            u.mem_write(SP-8,q(B+0x107627b))
            u.mem_write(B+0x551b2c0,bytes([profiling]))
            u.mem_write(parent,bytes(initial))
            u.mem_write(results,bytes(0x200))
            if size:
                u.mem_write(children,bytes(objects))
                u.mem_write(vector,b''.join(q(children+0x100*j) for j in range(size)))
            ip = g.run(state)
            regs = 'rsp rbp rbx r12 r13 r14 r15'.split()
            observed.append((ip,u.reg_read(REG['rax'])&255, [u.reg_read(REG[r]) for r in regs],
                             u.mem_read(results,0x200),u.mem_read(parent,0x90),
                             u.mem_read(children,len(objects)) if size else b''))
        assert observed[0]==observed[-1],(i,size,observed[0][:3],observed[-1][:3])
    return count+2*len(zeros)
