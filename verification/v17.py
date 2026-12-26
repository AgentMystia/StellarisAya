"""Function-level decision for the v17 serial SIMD build.

Eighteen searches use SSE2 for complete eight-element blocks after a
scalar probe, only when the whole declared range is on the same 4 KiB
page. Cross-page ranges, tails and the other eighteen sites stay scalar.
The SIMD contract assumes ordinary, stable memory and dead r10 and xmm0..2
at the exit. In-page reads can extend beyond the first hit. The layout
and caller checks run first through aya.py verify --v17.
"""
from __future__ import annotations

import io
import json
import random
import struct
from pathlib import Path

import unicorn as uc
from capstone.x86_const import X86_OP_REG
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, V17, build
from . import blocks, contracts, search, serial_vectors

SIMD = frozenset(contracts.SERIAL_SIMD)
SCALAR = frozenset(build.PRECISE_SCANS) - SIMD
SCRATCH = frozenset({"r10", "xmm0", "xmm1", "xmm2"})
SHAPES = {(2, 1, 2), (4, 1, 4), (4, 4, 1)}


def block_proof(width, step, scale):
    """Exhaustive lane arithmetic plus a solver check of the block bound.

    Every one of the 256 eight-lane comparison patterns is packed exactly as
    pcmpeqw/pcmpeqd + packssdw + pmovmskb produce it: two adjacent bits per
    lane. BSF of that mask is twice the first matching lane, and the shipped
    SHR/ADD or LEA turns it into the stock element offset. The solver part
    covers arbitrary 64-bit counts: a full block ends at or before the
    declared end, and a non-full remainder is shorter than eight elements.
    """
    for pattern in range(256):
        equal = [(pattern >> lane) & 1 for lane in range(8)]
        mask = 0
        for lane, hit in enumerate(equal):
            if hit:
                mask |= 3 << (2 * lane)
        if not mask:
            continue
        first = min(lane for lane, hit in enumerate(equal) if hit)
        bsf = (mask & -mask).bit_length() - 1
        assert bsf == 2 * first, (pattern, bsf, first)
        assert step * (bsf // 2) == step * first
        for start in range(0, 4096, 7):
            assert start * step + (bsf // 2) * step == (start + first) * step
    from .fixed_predicates import Solver
    solver = Solver()
    domain = f"""
    (reset) (set-logic QF_BV)
    (declare-const n (_ BitVec 64))
    (declare-const i (_ BitVec 64))
    (assert (bvugt n (_ bv0 64)))
    (assert (bvule n (_ bv2147483647 64)))
    (assert (bvule i n))
    (define-fun stride () (_ BitVec 64) (_ bv{step} 64))
    (define-fun width () (_ BitVec 64) (_ bv{width} 64))
    (define-fun end () (_ BitVec 64) (bvmul n stride))
    (define-fun off () (_ BitVec 64) (bvmul i stride))
    (define-fun block () (_ BitVec 64) (_ bv{8*step} 64))
    """
    claims = {
        "full_block_inside": f"""
        (assert (bvule (bvadd i (_ bv8 64)) n))
        (assert (bvugt (bvmul (bvadd i (_ bv8 64)) width)
                       (bvmul n width)))""",
        "tail_shorter_than_block": f"""
        (assert (bvult i n))
        (assert (bvugt (bvadd i (_ bv8 64)) n))
        (assert (bvuge (bvsub end off) block))""",
        "block_start_inside": f"""
        (assert (bvule (bvadd i (_ bv8 64)) n))
        (assert (bvugt off end))""",
    }
    try:
        result = {name: solver.run(solver.ctx, (domain + expr + " (check-sat)").encode())
                  .decode().strip() for name, expr in claims.items()}
    finally:
        solver.close()
    assert set(result.values()) == {"unsat"}, result
    return dict(lanes=256, **result)


def _footprint(trace):
    return [(addr, addr + size) for kind, addr, size in trace if kind == uc.UC_MEM_READ]


def _covered(ranges, lo, hi):
    marks = bytearray(hi - lo)
    for start, end in ranges:
        for pos in range(max(start, lo), min(end, hi)):
            marks[pos - lo] = 1
    return all(marks)


def simd_cases():
    """Valid vector states and partially readable prefixes.

    For the selected lengths up to 33, check every hit and a miss.
    For longer arrays, sample boundary and interior positions. A partial
    prefix either crosses the page boundary (the stock scalar fallback
    must fault at the first unreadable element) or stays inside the page
    (the probe proves the page readable and the wide loads are safe).
    """
    for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33,
              63, 64, 65, 100, 127, 128, 129, 255, 256, 257):
        hits = range(-1, n) if n <= 33 else (-1, 0, 1, n // 2, n - 2, n - 1)
        for hit in hits:
            yield n, n, hit
    for n in (17, 33, 64, 100):
        for readable in (1, 2, 7, 8, 9, 16):
            if readable >= n:
                continue
            for hit in (-1, 0, readable - 1):
                yield n, readable, hit


def simd_verify(stock, new, name, site, loop, reference, trial, rng):
    _, entry, _, found, absent = site
    for g in (reference, trial):
        g.enter = blocks.B + entry
        g.exits = [blocks.B + found, blocks.B + absent]
        g.uc.ctl_set_exits(g.exits)
    cmp = next(serial_vectors.dis.disasm(stock[entry:entry + 15], entry))
    src, needle = cmp.operands
    width = src.size
    normal = faulted = 0
    for n, readable, hit in simd_cases():
        inside = width * (n - readable) + 3
        for pad in (0, 1, 2, 3, inside):
            state = blocks.registers(rng)
            state["eflags"] |= rng.getrandbits(12) & 0x8D5
            if needle.type == X86_OP_REG:
                key = state[contracts.register(loop.key)] & ((1 << (width * 8)) - 1)
            else:
                key = needle.imm
            base = blocks.END - pad - readable * width
            state.update({loop.base: base, loop.limit: n * loop.step, loop.offset: 0})
            # A range that stays inside the page is fully mapped, so fill
            # the whole declared array. A crossing range fills only the
            # readable prefix; the rest must fault before it is read.
            count = n if pad >= width * (n - readable) else readable
            values = b"".join((key if hit >= 0 and i in (hit, count - 1) else key ^ 1)
                              .to_bytes(width, "little") for i in range(count))
            expected = serial_vectors.run(reference, state, base, values)
            actual = serial_vectors.run(trial, state, base, values)
            if expected[0] is None:
                assert actual == expected, (name, n, readable, hit, pad, "fault", actual, expected)
                faulted += 1
                continue
            assert actual[0] == expected[0], (name, n, readable, hit, pad, "exit")
            left = {k: v for k, v in expected[2].items() if k not in SCRATCH}
            right = {k: v for k, v in actual[2].items() if k not in SCRATCH}
            assert left == right, (name, n, readable, hit, pad,
                                   {k: (left.get(k), right.get(k))
                                    for k in set(left) | set(right) if left.get(k) != right.get(k)})
            ranges = _footprint(actual[1])
            lo, hi = base, base + n * width
            assert all(lo <= start and end <= hi for start, end in ranges), (name, n, readable, hit, pad, ranges)
            need = (hit + 1) * width if hit >= 0 else n * width
            assert _covered(ranges, lo, lo + need), (name, n, readable, hit, pad, ranges)
            normal += 1
    return dict(width=width, step=loop.step, scale=loop.scale, normal=normal, faults=faulted)


def scalar_verify(stock, new, name, site, loop, reference, trial, rng):
    _, entry, _, found, absent = site
    for g in (reference, trial):
        g.enter = blocks.B + entry
        g.exits = [blocks.B + found, blocks.B + absent]
        g.uc.ctl_set_exits(g.exits)
    cmp = next(serial_vectors.dis.disasm(stock[entry:entry + 15], entry))
    src, needle = cmp.operands
    width = src.size
    completed = faulted = 0
    for n, readable, hit, pad in serial_vectors.cases():
        state = blocks.registers(rng)
        state["eflags"] |= rng.getrandbits(12) & 0x8D5
        if needle.type == X86_OP_REG:
            key = state[contracts.register(loop.key)] & ((1 << (width * 8)) - 1)
        else:
            key = needle.imm
        base = blocks.END - pad - readable * width
        state.update({loop.base: base, loop.limit: n * loop.step, loop.offset: 0})
        values = b"".join((key if hit >= 0 and i in (hit, readable - 1) else key ^ 1)
                          .to_bytes(width, "little") for i in range(readable))
        expected = serial_vectors.run(reference, state, base, values)
        actual = serial_vectors.run(trial, state, base, values)
        assert expected == actual, (name, n, readable, hit, pad)
        if expected[0] is None:
            faulted += 1
        else:
            completed += 1
    return dict(width=width, step=loop.step, scale=loop.scale,
                normal=completed, faults=faulted)


def simd_negatives(stock, new, name, site):
    """Damage each SIMD loop and require the shape verifier to reject it."""
    start = search.Reader(serial_vectors.dis, new, site[1]).target("jmp")
    seq = list(serial_vectors.dis.disasm(new[start:start + 256], start))
    stop = next(i for i in seq if i.mnemonic == "jmp" and i.operands[0].imm == site[3])
    code = [i for i in seq if i.address < stop.address]
    changes = {}
    # Loop back edge, match branch, BSF shift and the final stock CMP.
    for ins in code:
        if ins.mnemonic in ("jbe", "jne") and ins.address not in changes:
            changes[ins.address] = bytes([new[ins.address] ^ 1])
        if ins.mnemonic == "shr" and ins.op_str.endswith(", 1"):
            changes[ins.address + ins.size - 1] = b"\x02"
        if ins.mnemonic == "cmp" and "ptr [" in ins.op_str:
            changes[ins.address + ins.modrm_offset - 1] = bytes([new[ins.address + ins.modrm_offset - 1] ^ 1])
    assert changes, name
    for pc, change in changes.items():
        damaged = bytearray(new)
        damaged[pc:pc + len(change)] = change
        try:
            search.verify(serial_vectors.dis, stock, bytes(damaged), site, precise=True)
        except search.InvalidSearch:
            continue
        raise AssertionError((name, hex(pc), "accepted damaged SIMD loop"))
    return [hex(pc) for pc in changes]


def verify(stock, new):
    """Use the original image as the oracle and report the measured digest."""
    if not __debug__:
        raise RuntimeError("Assertions are required")
    assert build.digest(stock) == ORIGINAL and build.digest(new) == V17
    assert contracts.SERIAL_SCRATCH == "r10 xmm0 xmm1 xmm2"
    scans = build.PRECISE_SCANS
    assert len(scans) == 36 and SIMD | SCALAR == set(scans) and not SIMD & SCALAR
    loops = {site[1]: search.verify(serial_vectors.dis, stock, new, site, precise=True)
             for site in scans.values()}
    reference, trial = serial_vectors.guest(stock, scans), serial_vectors.guest(new, scans)
    rng = random.Random(27144646)
    report, proofs, negatives = {}, {}, {}
    for name, site in scans.items():
        loop = loops[site[1]]
        if name in SIMD:
            report[name] = simd_verify(stock, new, name, site, loop, reference, trial, rng)
            shape = (loop.size, loop.step, loop.scale)
            if shape not in proofs:
                proofs[shape] = block_proof(*shape)
            negatives[name] = simd_negatives(stock, new, name, site)
        else:
            report[name] = scalar_verify(stock, new, name, site, loop, reference, trial, rng)
    assert set(proofs) == SHAPES, set(proofs)
    edges = serial_vectors.incoming(stock, scans, loops)
    updated = serial_vectors.incoming(new, scans)
    # The cap_179 CMP immediate looks like a short branch in the original
    # and disappears when the CMP is replaced by the redirect.
    embedded = updated.pop("embedded")
    assert updated == {k: v for k, v in edges.items() if k != "embedded"}
    for pc in set(embedded) ^ set(edges["embedded"]):
        assert any(a <= int(pc, 16) < b for _, a, b, _, _ in scans.values()), pc
    edges["candidate_embedded"] = embedded
    return dict(stock=ORIGINAL, candidate=V17, simd=sorted(SIMD), scalar=sorted(SCALAR),
                sites=report, proofs={str(k): v for k, v in proofs.items()},
                negative_sites=negatives, direct_entries=edges, scope=__doc__.strip())


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(f).read_bytes() for f in __import__("sys").argv[1:])), indent=2))
