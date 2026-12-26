"""Original vs release: whole loop exits, requested growth and complete destinations."""
from hashlib import sha256
import random
import struct
from collections import Counter

if __package__:
    from .blocks import B, END, HEAP, SP, REG, Guest, q, registers
else:
    from blocks import B, END, HEAP, SP, REG, Guest, q, registers


def filter_vectors(guests, count, seed):
    rng = random.Random(seed)
    obj = END + 0x1000
    src = HEAP + 0x100
    table = HEAP + 0x80000
    sizes = [1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 203, 337, 512]
    exits = Counter()
    for guest in guests:
        guest.enter = B + 0xA2ADF6
        guest.exits = [B + a for a in (0xA2AFA8, 0xA2B25A, 0xA2B3F8)]
        guest.uc.ctl_set_exits(guest.exits)
        guest.uc.mem_map(B + 0x47C7000, 4096, 1)
        guest.uc.mem_write(B + 0x47C7538, q(table))
        guest.uc.mem_map(B + 0x382A000, 4096, 1)
        guest.uc.mem_write(B + 0x382A004, struct.pack('<f', 1.5))
    for i in range(count + 12 * len(sizes)):
        n = sizes[i // 12] if i < 12 * len(sizes) else rng.randint(1, 97)
        mode = i % 12
        inc, exc = 0xFFFFFFFF, 0
        if mode == 4:
            inc = 0
        elif mode == 5:
            inc, exc = rng.getrandbits(32), rng.getrandbits(32)
        elif mode == 6:
            exc = 1 << rng.randrange(32)
        keys = [rng.randrange(-8, 24) for _ in range(n)]
        bits = {key: rng.randrange(1, 2**32) for key in keys}
        if mode in (1, 2, 3):
            pos = (0, n//2, n-1)[mode-1]
            keys[pos] = 32
            bits[32] = 0
        records = b''.join(rng.randbytes(8) + struct.pack('<i', k) + rng.randbytes(4) for k in keys)
        rows = END - len(records) - (i % 3)
        # The last readable byte of the source often borders an unmapped page.
        initial = bytearray(rng.randbytes(0x200 + n*20 + 128))
        off = 0x100 + i % 16
        dest = off + n*4 + 17
        first = int(mode == 9)
        struct.pack_into('<QII', initial, 0x10, obj+off, n + first - int(mode == 7), first)
        struct.pack_into('<QII', initial, 0x38, obj+dest, n + first - int(mode == 8), first)
        state = registers(rng)
        state.update(rax=table, rbp=obj, r14=src, r12=n, r15=inc, rbx=exc, rcx=100000)
        results = []
        spill = rng.randbytes(0x48)
        for g in guests:
            uc = g.uc
            uc.mem_write(SP, spill)
            uc.mem_write(SP+0x38, q(obj+0x30)+q(obj+8))
            uc.mem_write(obj, bytes(initial))
            uc.mem_write(src+0x38, q(rows))
            uc.mem_write(rows, records)
            for k,v in bits.items():
                uc.mem_write(table+176*k+0x9c, struct.pack('<I', v))
            ip = g.run(state)
            results.append((ip, uc.reg_read(REG['rsp']), uc.mem_read(obj, len(initial)),
                            uc.reg_read(REG['rdi']) if ip != 0xA2AFA8 else None))
        assert results[0] == results[-1], (i, mode, n, results[0][0], results[-1][0])
        exits[hex(results[0][0])] += 1
    assert len(exits) == 3
    return dict(exits)


def compare(raw, target, features, count, seed):
    if 'ui_hint' in features:
        print('window list', update_vectors([Guest(raw),Guest(target)],count,seed),flush=True)
    if 'roots' in features:
        print('high-bit seed', root_high_bit([Guest(raw), Guest(target)],seed), flush=True)
    if 'filter' in features:
        print('overlap fallback', overlapping_prefix([Guest(raw), Guest(target)],seed,target), flush=True)
    if 'retain' in features:
        print('retain', retain_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
        print('retain runs', retain_chain([Guest(raw), Guest(target)], count, seed), flush=True)
    if 'merge_append' in features:
        print('merge insertion', merge_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
    if 'validate' in features:
        if __package__:
            from . import dispatch
        else:
            import dispatch
        dispatch.run(raw, [Guest(raw), Guest(target)])
        if 'logic' in features:
            print('logical dispatch',dispatch.logical(raw,[Guest(raw),Guest(target)],count,seed))
        print('scope validation', validate_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
    if 'read_ahead' in features:
        print('release_hint', hint_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
    if 'visibility' in features:
        print('visibility', visibility_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
    for group, test, cases in [('roots', root_vectors, ('root_a','root_b','root_c')), ('mark', mark_vectors, ('mark_merge','mark_scale'))]:
        if group in features:
            for name in cases:
                print(name, test([Guest(raw), Guest(target)],count,seed,name), flush=True)
    if 'links' in features:
        print('retained link:', link_vectors([Guest(raw), Guest(target)], count, seed), flush=True)
    if 'filter' in features:
        print('masked copy:', filter_vectors([Guest(raw), Guest(target)], count, seed), flush=True)


def link_vectors(guests, count, seed):
    rng = random.Random(seed)
    obj = END + 0x1000
    exits = Counter()
    for g in guests:
        g.enter = B+0xA2B113
        g.exits = [B+0xA2B13A, B+0xA2B5B6]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B+0x382A000, 4096, 1)
        g.uc.mem_write(B+0x382A004, struct.pack('<f', 1.5))
    for i in range(count+64):
        n = i//2 if i < 64 else rng.randint(0, 384)
        initial = bytearray(rng.randbytes(0x100+n*32))
        struct.pack_into('<QII', initial, 8, obj+0x80+i%16, n+int(i%3!=0), n)
        spill = bytearray(rng.randbytes(0x38))
        if i%4 < 2:
            struct.pack_into('<Q', spill, 16, B+0x47C75F0)
        state = registers(rng)
        state['r13'] = obj
        results = []
        for g in guests:
            g.uc.mem_write(obj, bytes(initial))
            g.uc.mem_write(SP, bytes(spill))
            ip = g.run(state)
            live = ('rsp','rbx','rbp','r12','r13','r14','r15')
            if ip == 0xA2B5B6:
                live += ('rdi','rdx')
            results.append((ip, [g.uc.reg_read(REG[k]) for k in live], g.uc.mem_read(obj, len(initial)),
                            g.uc.mem_read(SP+8, 0x30)))
        assert results[0] == results[-1], (i, n, results[0][:2], results[-1][:2])
        exits[hex(results[0][0])] += 1
    assert len(exits) == 2
    return dict(exits)


def root_vectors(guests, count, seed, name):
    from math import isqrt
    rng = random.Random(seed)
    start, end, operand = {
        'root_a': (0x1C2C703, 0x1C2C74C, 'rdi'),
        'root_b': (0x1C2BB68, 0x1C2BCE9, 'rcx'),
        'root_c': (0x1C2CC61, 0x1C2CCC4, 'rcx'),
    }[name]
    for g in guests:
        g.enter = B+start
        g.exits = [B+end]
        g.uc.ctl_set_exits(g.exits)
    # An injected missing seed term at 16 produces 1 instead of 4.
    # Exercise that mismatch before any small inputs can divide by zero.
    values = [16] + [k for i in range(1,64) for k in (2**i-1,2**i,2**i+1)
                     if 2 <= k < 2**63 and k != 16]
    for j in [2, 3, 10, 255, 256, 65535, 65536, 99999, 100000, 3037000499]:
        values.extend([j*j-1,j*j,j*j+1])
    for _ in range(count):
        v = rng.randrange(2, 1<<63)
        r = isqrt(v)
        values.extend([v, r*r + rng.randrange(-1,2)])
    for n in values:
        state = registers(rng)
        state[operand] = n
        results = []
        for g in guests:
            g.run(state)
            assert g.uc.reg_read(REG['rsi']) == isqrt(n)
            results.append({k:g.uc.reg_read(v) for k,v in REG.items()})
        assert results[0] == results[-1], (name, n, results)
    return len(values)


def mark_vectors(guests, count, seed, name):
    rng = random.Random(seed)
    addr = END+0x1120
    start, end = {'mark_merge': (0xA37D66, 0xA37D71), 'mark_scale': (0xA380F9, 0xA38104)}[name]
    for g in guests:
        g.enter = B+start
        g.exits = [B+end]
        g.uc.ctl_set_exits(g.exits)
    cases = [0,0xffffffff,0xdfffffff,0x20000000,0xa0000000]
    cases += [1<<i for i in range(32)] + [rng.getrandbits(32) for _ in range(count)]
    for i,x in enumerate(cases):
        state = registers(rng)
        offset = rng.randint(-512, 512)*176
        state['rcx'] = offset & (2**64-1)
        state['rax'] = addr-offset-0xa8
        if name == 'mark_scale':
            state['rax'],state['rcx'] = state['rcx'],state['rax']
        prefix, suffix = rng.randbytes(16), rng.randbytes(16)
        for g in guests:
            g.uc.mem_write(addr-16, prefix + struct.pack('<I', x) + suffix)
            g.run(state)
            assert g.uc.mem_read(addr-16,36) == prefix + struct.pack('<I', x | (1<<29)) + suffix
            assert all(g.uc.reg_read(REG[k])==v for k,v in state.items() if k!='eflags'), (name,i)
    return len(cases)


def hint_vectors(guests, count, seed):
    """Guard-page endings around the lookahead. Recheck the real atomic decrement."""
    rng = random.Random(seed)
    obj, vt = END+0x2000, HEAP+0x800
    for g in guests:
        g.enter, g.exits = B+0xE9D770, [B+0xE9D786]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_write(obj, q(vt))
        g.uc.mem_write(obj+0x100, q(vt+0x200))
        g.uc.mem_write(vt+0x260, q(B+0xA35030))
        g.uc.mem_write(B+0xA28540, bytes.fromhex('ff4710 c3'))
    for i in range(count+64):
        remain = i%32+1 if i < 64 else rng.randrange(1,74)
        if 58 <= i < 64:
            remain = (127, 128, 255, 256, 511, 512)[i-58]
        index = rng.randrange(48)
        begin = END-(index+remain)*32
        state = registers(rng)
        state.update(r12=begin, r13=32*(index+remain), rbx=index*32)
        rows = b''.join(q(obj+(0x100 if i%4 and j%7!=i%7 else 0))+
                        rng.randbytes(24) for j in range(remain))
        results = []
        for g in guests:
            g.uc.mem_write(begin+index*32, rows)
            g.uc.mem_write(vt+0x60, q(B+(0xA35030,0xA2B1D0,0xA28540)[i%3]))
            g.uc.mem_write(obj+0x10, bytes(4))
            g.uc.mem_write(obj+0xb4, struct.pack('<I',remain+2+i))
            g.run(state)
            results.append(({k:g.uc.reg_read(REG[k]) for k in
                            'rbp rbx r12 r13 r14 r15 rsp rdi rsi rax'.split()},
                            g.uc.mem_read(obj,0xc0)))
        assert results[0] == results[-1], (i, results)
    return count+64


def visibility_vectors(guests, count, seed):
    """Exercise the native byte getter and an observable alternate callback."""
    rng = random.Random(seed)
    obj = END+0x1000
    vt = HEAP+0x1000
    getter = B+0x1E9BD00
    for g in guests:
        g.enter = B+0x3613730
        g.exits = [B+0x3613747, B+0x3613AB2]
        g.uc.ctl_set_exits(g.exits)
        # Alternate virtual slot: count each call and return another byte.
        g.uc.mem_write(getter+16, bytes.fromhex('ff4710 8a87ba000000 c3'))
    for i in range(count+768):
        state = registers(rng)
        state['rdi'] = obj if i%3 else 0
        record = bytearray(rng.randbytes(0x180))
        record[:8] = q(vt)
        record[0x78:0x80] = q(obj if i%2 else 0)
        record[0xb9] = (i//3)%256
        results = []
        for g in guests:
            g.uc.mem_write(obj, bytes(record))
            g.uc.mem_write(vt+0x80, q(getter+16 if i%3==2 else getter))
            ip = g.run(state)
            results.append((ip, [g.uc.reg_read(REG[k]) for k in REG if k not in ('rdx','rcx','eflags')],
                            g.uc.mem_read(SP+16,8), g.uc.mem_read(obj,len(record))))
        assert results[0] == results[-1], (i, results[0][:2], results[-1][:2])
    return count+768


def update_vectors(guests, count, seed):
    """Include a protection boundary immediately after the last pointer."""
    rng = random.Random(seed)
    for g in guests:
        g.configure('update_hint')
    obj = HEAP+0x100
    for i in range(count+512):
        remain = i%32+1 if i<512 else rng.randrange(1,512)
        index = rng.randrange(64)
        begin = END-8*(index+remain)
        cells = bytearray(rng.randbytes(8*remain))
        cells[:8] = q(obj)
        if remain>16 and i%3==0:
            cells[16*8:17*8] = q(0)
        value = bytes([0 if i%2==0 else (i//2)%255+1])
        state = registers(rng)
        state.update(r15=begin, r13=8*index, rbp=8*(index+remain))
        results = []
        for g in guests:
            g.uc.mem_write(begin+8*index, bytes(cells))
            g.uc.mem_write(obj+8, value)
            ip = g.run(state)
            results.append((ip,[g.uc.reg_read(r) for r in REG.values()]))
        assert results[0]==results[-1], (i,results)
    return count+512


def merge_vectors(guests, count, seed):
    rng = random.Random(seed)
    obj, src = END+0x1000, END-16
    exits = Counter()
    for g in guests:
        g.enter = B+0xA37D20
        g.exits = [B+a for a in (0xA37D51, 0xA2B25A, 0xA3820D)]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B+0x382A000, 4096, 1)
        g.uc.mem_write(B+0x382A004, struct.pack('<f', 1.5))
    for i in range(count+64):
        n = i//4 if i < 64 else rng.randint(0,432)
        m = n if i%5 else rng.randint(0,432)
        initial = bytearray(rng.randbytes(0x200+n*4+m*16))
        keys, rows = obj+0x100+i%8, obj+0x140+n*4+i%16
        struct.pack_into('<QII', initial, 0x10, keys, n + int(i%4!=1), n)
        struct.pack_into('<QII', initial, 0x38, rows, m + int(i%4!=2), m)
        record = rng.randbytes(16)
        state = registers(rng)
        state.update(r12=obj, r14=src, r15=src+16, rsi=n)
        spill = rng.randbytes(0x58)
        results = []
        for g in guests:
            uc = g.uc
            uc.mem_write(obj, bytes(initial))
            uc.mem_write(src, record)
            uc.mem_write(SP, spill)
            uc.mem_write(SP+0x18, record[8:12])
            uc.mem_write(SP+0x48, q(obj+0x30)+q(obj+8))
            ip = g.run(state)
            regs = ('rsp','rbp','r12','r13','r14','r15') if ip == 0xA37D51 else ('rdi','rsp')
            results.append((ip, [uc.reg_read(REG[k]) for k in regs], uc.mem_read(obj, len(initial))))
        assert results[0] == results[-1], (i, n, m, results[0][:2], results[-1][:2])
        exits[hex(results[0][0])] += 1
    assert len(exits)==3
    return dict(exits)


def validate_vectors(guests, count, seed):
    rng = random.Random(seed)
    obj, scope, vt = HEAP+0x2000, HEAP+0x3000, HEAP+0x4000
    for g in guests:
        g.enter = B+0x1248F38
        g.exits = [B+i for i in (0x1248F9E, 0x1248F52, 0x1248FAA)]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B+0x551B000,4096,1)
        g.uc.mem_write(obj, q(vt))
        g.uc.mem_write(scope, q(vt))
        g.uc.mem_write(vt+0x40,q(B+0xA75560+32))
        g.uc.mem_write(vt+0xA0,q(B+0xA75560+32))
        g.uc.mem_write(B+0xA75560+32,bytes.fromhex('b801000000c3'))
        # Counterexample for matching only the first two instruction bytes.
        g.uc.mem_write(B+0xA75560+48,bytes.fromhex('31c0 ff c0 c3'))
        # Non-default validator, always false.
        g.uc.mem_write(B+0xA75560+64,bytes.fromhex('31c0 c3'))
    for i in range(count+32):
        getter = (0xA75560,0x104CE90,0x2D809A0,0xA75560+48)[i%4]
        state = registers(rng)
        state.update(rdi=obj,rsi=scope)
        # In addition to testing the profiling branch before allocation,
        # start after the native profiling constructor with caller-saved
        # registers clobbered, as a real allocation is allowed to do.
        active = i%11 == 0
        if active:
            state.update(rbx=obj,r14=scope,rdi=rng.getrandbits(64),
                         rsi=rng.getrandbits(64),r15=0x1111)
        results = []
        for g in guests:
            g.enter = B+(0x1248F82 if active else 0x1248F38)
            uc = g.uc
            uc.mem_write(vt+0x78,q(B+getter))
            uc.mem_write(vt+0xC0,q(B+(0x1249A50 if i%5 else 0xA75560+64)))
            uc.mem_write(B+0x551B2C0, bytes([int(i%7==0)]))
            uc.mem_write(scope+8, q(0xFFFFFFFFFFFFFFFF))
            uc.mem_write(SP, q(0x1111))
            ip = g.run(state)
            regs = ['rsp','rbx','rbp','r12','r13','r14','r15']
            if ip==0x1248F9E:
                regs += ['rax','rdi','rsi']
            results.append((ip,[uc.reg_read(REG[k]) for k in regs],uc.mem_read(SP,8)))
        assert results[0] == results[-1], (i, results)
    return count+32


def retain_vectors(guests, count, seed):
    """Check both callbacks, refcount changes and transferred row, including padding."""
    rng = random.Random(seed)
    obj, mod, name = END+0x1000, END+0x5000, END+0x6000
    vt1, vt2 = HEAP+0x200, HEAP+0x400
    for g in guests:
        g.enter = B+0xA2B0D9
        g.exits = [B+0xA2B0D0, B+0xA2B5B6]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B+0x382A000,4096,1)
        g.uc.mem_write(B+0x382A004, struct.pack('<f',1.5))
        # Alternate callbacks return the same pointer but leave an observable count.
        g.uc.mem_write(B+0xA28540, bytes.fromhex('ff4710 4889f8 c3'))
        g.uc.mem_write(B+0xA28550, bytes.fromhex('ff4718 4889f8 c3'))
        g.uc.mem_write(mod, q(vt1))
        g.uc.mem_write(name, q(vt2))
    for i in range(count+64):
        n = rng.randrange(160)
        dst = bytearray(rng.randbytes(0x2000))
        struct.pack_into('<QII',dst,8,obj+0x100+i%16,n+int(i%5!=0),n)
        bytes32 = q(mod)+rng.randbytes(8)+q(name)+rng.randbytes(8)
        state = registers(rng)
        state.update(r13=obj, r14=END, r15=END-32)
        spill = rng.randbytes(0x38)
        start_count = (1, 0, 0x7fffffff, 0xffffffff, rng.getrandbits(32))[i%5]
        results = []
        for g in guests:
            uc = g.uc
            uc.mem_write(SP,spill)
            uc.mem_write(obj, bytes(dst))
            uc.mem_write(END-32,bytes32)
            uc.mem_write(mod+0xb4,struct.pack('<I', start_count))
            uc.mem_write(mod+0x18,bytes(4))
            uc.mem_write(name+0x10,bytes(4))
            uc.mem_write(vt1+0x58,q(B+(0xA35020,0xA28550,0xA35020,0xA2B1C0)[i%4]))
            uc.mem_write(vt2+8,q(B+(0xA28540 if i%4==2 else 0xA28530)))
            ip = g.run(state)
            regs = ['rsp','rbx','rbp','r12','r13','r14','r15']
            if ip == 0xA2B5B6:
                regs.extend(['rdi','rdx'])
            else:
                regs.extend(['rax','rdi'])
            results.append((ip,[uc.reg_read(REG[k]) for k in regs],uc.mem_read(obj,len(dst)),
                            uc.mem_read(mod,0xc0),uc.mem_read(name,32),uc.mem_read(SP+0x10,8)))
        assert results[0]==results[-1], (i, results[0][:2],results[-1][:2])
    return count+64


def negative(data, symbols, counters, fail_test):
    """Remove one critical instruction from each new path in private emulator memory."""
    import io
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from elftools.elf.elffile import ELFFile
    code = ELFFile(io.BytesIO(data)).get_section_by_name('.text.aya')
    if not code:
        return
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    if 'and_child' in counters:
        if __package__:
            from . import dispatch
        else:
            import dispatch
        for name in ('and_child','or_head','or_next'):
            start = symbols['kernel_'+name]
            instruction = next(i for i in dis.disasm(data[start:start+128],start)
                               if i.mnemonic == 'add' and i.op_str == 'rax, 0x10')
            change = bytes(instruction.bytes[:-1]) + b'\x08'
            # Getters and vtable addresses in the game code are unmodified.
            fail_test(name,instruction.address,change,lambda g: dispatch.logical(data,[g],128,42))
    experiments = {
        'filter': ('movups xmmword ptr [r8 + rdx*4], xmm4', filter_vectors),
        'link': ('mov byte ptr [rdi + 0x1c], r10b', link_vectors),
        'merge_append': ('mov qword ptr [rdi + rsi], rax', merge_vectors),
        'visibility': ('mov al, byte ptr [rdi + 0xb9]', visibility_vectors),
        'validate': ('mov rdi, rbx', validate_vectors),
        'retain': ('mov dword ptr [r9 + 0x18], ebp', retain_vectors),
        'release_hint': ('mov rsi, r15', hint_vectors),
        'update_hint': ('cmp byte ptr [rbx + 8], 0', update_vectors),
    }
    for site in ('root_a','root_b','root_c'):
        experiments[site] = ('mov eax, 1', root_vectors)
    for site in ('mark_merge','mark_scale'):
        experiments[site] = ('or dword ptr [rax + rcx + 0xa8], 0x20000000', mark_vectors)
    for site,(what,test) in experiments.items():
        if site not in counters:
            continue
        start = symbols['kernel_'+site]
        instruction = next(i for i in dis.disasm(data[start:start+1024], start)
                           if i.mnemonic+' '+i.op_str==what)
        change = bytes.fromhex('b800000000') if site.startswith('root_') else b'\x90'*instruction.size
        if site=='update_hint':
            change = bytes(instruction.bytes[:-1]) + b'\x01'
        assert len(change) == instruction.size
        extra = [site] if test in (root_vectors, mark_vectors) else []
        fail_test(site,instruction.address,change,lambda g:test([g],8,42,*extra))


def root_high_bit(guests, seed):
    """Compare the unchanged high-bit seed. Avoid executing signed divisions
    outside the native positive-root domain."""
    rng = random.Random(seed)
    inputs = [1 << 63, (1 << 63)+1, (1 << 64)-1]
    inputs += [(1 << 63) | rng.getrandbits(63) for _ in range(128)]
    for start, operand in [(0x1C2C703,'rdi'), (0x1C2BB68,'rcx'), (0x1C2CC61,'rcx')]:
        for g in guests:
            g.enter, g.exits = B+start, [B+start+6]
            g.uc.ctl_set_exits(g.exits)
        for n in inputs:
            state = registers(rng)
            state[operand] = n
            for g in guests:
                g.run(state)
                assert g.uc.reg_read(REG['rdx']) == n >> 1
                for k, v in state.items():
                    if k not in ('rdx','eflags'):
                        assert g.uc.reg_read(REG[k]) == v, (hex(start), n, k)
    return len(inputs)*3


def overlapping_prefix(guests, seed, target):
    """v11 must rejoin the original loop before fetching any overlapping row."""
    from patcher import ORDERED, V11, V11S, V12, V12U
    identity = sha256(target).hexdigest()
    assert guests[1].threaded == (identity in (ORDERED, V11, V11S, V12, V12U))
    rng = random.Random(seed)
    obj, src, rows = END+0x1000, HEAP+0x2000, END+0x4000
    for g in guests:
        g.enter = B+0xA2ADF6
        # Only v10 runs its scalar copy on overlapping buffers.
        g.first_row = 0x5910A30 if g.threaded and identity == ORDERED else 0xA2AE0D
        g.exits = [B+g.first_row, B+0xA2AFA8]
        g.uc.ctl_set_exits(g.exits)
    tested = 0
    for n in (4, 5, 7, 8, 16, 43):
        for k in (4, 16):
            for delta in (-k*n+1, -k, 0, k, 16*n-1):
                state = registers(rng)
                state.update(rbp=obj,r14=src,r12=n,r15=0xffffffff,rbx=0)
                initial = bytearray(rng.randbytes(0x5000))
                ids = rows+delta if k==4 else obj+0x100
                rec = rows+delta if k==16 else obj+0x400
                struct.pack_into('<QII',initial,0x10,ids,n,0)
                struct.pack_into('<QII',initial,0x38,rec,n,0)
                for g in guests:
                    g.uc.mem_write(obj,bytes(initial))
                    g.uc.mem_write(src+0x38,q(rows))
                    ip = g.run(state)
                    assert ip == g.first_row
                    assert g.uc.reg_read(REG['r12']) == n*16
                    assert g.uc.reg_read(REG['r13']) == 0
                    assert g.uc.mem_read(obj,len(initial)) == initial
                tested += 1
    return tested


def retain_chain(guests,count,seed):
    """Whole reference runs with static prefixes and custom/atomic callbacks."""
    rng = random.Random(seed)
    obj, mods, names = END+0x1000, END+0x5000, END+0x6000
    for g in guests:
        g.enter = B+0xA2B0D9
        g.exits = [B+0xA2B155,B+0xA2B5B6]
        u = g.uc
        u.ctl_set_exits(g.exits)
        u.mem_map(B+0x382A000,4096,1)
        u.mem_write(B+0x382A004,struct.pack('<f',1.5))
        u.mem_write(B+0xA28540,bytes.fromhex('ff4710 4889f8 c3'))
        u.mem_write(B+0xA28550,bytes.fromhex('ff4718 4889f8 c3'))
        for j,fn in enumerate((0xA35020,0xA28550,0xA2B1C0,0xA28530,0xA28540)):
            vt = HEAP+0x100+j*0x200
            u.mem_write(vt+(0x58 if j<3 else 8),q(B+fn))
    for i in range(count+128):
        n = 1+i%32 if i<128 else rng.randint(1,80)
        if 120 <= i < 128:
            n = (127, 128, 129, 203, 255, 256, 257, 337)[i-120]
        prefix = n if i%8==0 else rng.randrange(n+1)
        base = rng.randrange(12)
        limit = base+(rng.randrange(n) if i%7==0 else n)
        header = bytearray(rng.randbytes(0x100+32*(n+base)))
        struct.pack_into('<QII',header,8,obj+0xe0+i%16,limit,base)
        objects = bytearray(0x1200)
        for j in range(5):
            offset = j*0x100 if j<3 else 0x1000+(j-3)*0x100
            objects[offset:offset+8] = q(HEAP+0x100+j*0x200)
        def row(j):
            p = q(mods+(0 if j<prefix else rng.randrange(3))*0x100)
            k = q(names+(0 if j<prefix else rng.randrange(2))*0x100)
            return p+rng.randbytes(8)+k+rng.randbytes(8)
        data = b''.join(map(row,range(n)))
        state = registers(rng)
        state.update(r13=obj,r14=END,r15=END-32*n)
        spill=rng.randbytes(0x38)
        observed=[]
        for g in guests:
            u = g.uc
            u.mem_write(obj,bytes(header))
            u.mem_write(mods,bytes(objects))
            u.mem_write(SP,spill)
            u.mem_write(END-32*n,data)
            ip = g.run(state)
            observed.append((ip,[u.reg_read(REG[k]) for k in
                                 'rsp rbp rbx r12 r13 r14 r15'.split()],
                             u.mem_read(obj,len(header)),u.mem_read(mods,len(objects)),
                             u.mem_read(SP+0x10,8)))
        assert observed[0]==observed[-1],(i,n,base,prefix,limit,observed[0][:2],observed[-1][:2])
    return count+128
