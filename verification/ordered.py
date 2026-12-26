"""Name queries ending at a protection boundary and early exits before an invalid pointer."""
import random
import struct

if __package__:
    from .blocks import B, DUMMY, END, HEAP, SP, REG, q, registers
else:
    from blocks import B, DUMMY, END, HEAP, SP, REG, q, registers


def boundaries(guests):
    key = b"0123456789abcdef-ordered"
    owner, rows, key_at = HEAP + 0x200, HEAP + 0x600, HEAP + 0xE00
    null, real = HEAP + 0x1000, HEAP + 0x1200
    shorter, same_length, winner, second = (HEAP + 0x3000 + i*256 for i in range(4))
    bad = END + 0x100000
    for guest in guests:
        guest.configure("rarity")
        mem = guest.uc.mem_write
        mem(DUMMY, q(null))
        mem(null+16, q(B+0xA34FE0))
        mem(real+16, q(B+0x118E730))
        mem(key_at, key + b"!" + key[1:])
        mem(SP+0x30, q(key_at)+q(len(key)))
        mem(SP+0x18, q(owner))
        for item in (shorter, same_length, winner, second):
            mem(item, q(real))
            mem(item+0x20, q(key_at+(len(key) if item==same_length else 0)) +
                q(len(key)-int(item==shorter)))
            mem(item+0x71, bytes(1))

    rng = random.Random(27144646)
    executed = 0
    for size in (1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 129):
        table = END-8*size
        for index in sorted({0, size-1, size, *range(min(size, 9))}):
            # A duplicate, then unreadable objects. A premature length load
            # after the answer can fault even when no strings are compared.
            pointers = [shorter if j%3 else same_length for j in range(index)]
            pointers.extend([winner, second] + [bad]*size)
            payload = b''.join(q(ptr) for ptr in pointers[:size])
            for n in range(7):
                members = [0 if j%2 else winner+(1<<32) for j in range(n)]
                if members:
                    members[-1] = winner if n!=3 else second
                disabled = int(n==2)
                expected = index < size and not disabled and winner in members
                state = registers(rng)
                state.update(rax=HEAP, rbx=size)
                for guest in guests:
                    u = guest.uc
                    u.mem_write(HEAP+0x40, q(table))
                    u.mem_write(table, payload)
                    u.mem_write(winner+0x71, bytes([disabled]))
                    u.mem_write(SP+15, bytes((2,13,0,0,0)))
                    u.mem_write(owner+0x290, struct.pack("<QII", rows, n, n))
                    for j, member in enumerate(members):
                        u.mem_write(rows+40*j+8, q(member))
                    guest.run(state)
                    assert u.reg_read(REG['rbx'])&255 == int(not expected), (size,index,n)
                    assert u.mem_read(SP+16,1)[0] == (2 if expected else 13)
                    assert u.reg_read(REG['rsp']) == SP
                    assert u.mem_read(table,8*size) == payload
                executed += 1
    return executed
