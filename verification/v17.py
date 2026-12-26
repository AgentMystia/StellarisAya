"""Function-level decision for the v17 serial SIMD build.

Eighteen searches use SSE2 for complete eight-element blocks after a
scalar probe, only when the whole declared range is on the same 4 KiB
page. Cross-page ranges, tails and the other eighteen sites stay scalar.
The SIMD contract assumes ordinary, stable memory and dead r10 and xmm0..2
at the exit. In-page reads can extend beyond the first hit. The layout
and caller checks run first through aya.py verify --v17.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

import unicorn as uc
from capstone.x86_const import X86_OP_REG

from patcher import ORIGINAL, RESEARCH, V17_BUILDS, SINGLE_PASS_BUILDS, build
from . import blocks, contracts, search, serial_vectors
from .simd_proof import SHAPES, induction as block_proof

SIMD = frozenset(contracts.SERIAL_SIMD)
SCALAR = frozenset(build.PRECISE_SCANS) - SIMD
SCRATCH = frozenset(contracts.SERIAL_SCRATCH.split())


def read_trace(base, width, n, hit, *, single_pass=False):
    """Predict every Unicorn memory event independently of the candidate.

    Unicorn 2.1.0 reports a MOVDQU as two consecutive eight-byte reads.
    Only v17 repeats the first scalar probe in block zero on a miss.
    """
    last = base + n * width - 1
    stop = hit + 1 if hit >= 0 else n
    def scalar(i):
        return (uc.UC_MEM_READ, base + i * width, width)
    reads = []
    cursor = 0
    if n >= 8 + single_pass and base >> 12 == last >> 12:
        reads.append(scalar(0))
        if hit == 0:
            return reads
        cursor = int(single_pass)
        while cursor + 8 <= n:
            start = base + cursor * width
            reads.extend((uc.UC_MEM_READ, start + j, 8) for j in range(0, 8 * width, 8))
            cursor += 8
            if 0 <= hit < cursor:
                return reads if single_pass else reads + [scalar(hit)]
    return reads + [scalar(i) for i in range(cursor, stop)]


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


def simd_verify(stock, name, site, loop, reference, trial, rng, controls):
    _, entry, _, found, absent = site
    for g in (reference, trial, *controls.values()):
        g.enter = blocks.B + entry
        g.exits = [blocks.B + found, blocks.B + absent]
        g.uc.ctl_set_exits(g.exits)
    cmp = next(serial_vectors.dis.disasm(stock[entry:entry + 15], entry))
    src, needle = cmp.operands
    width = src.size

    def compare(n, count, hits, pad, control=None):
        state = blocks.registers(rng)
        state["eflags"] |= rng.getrandbits(12) & 0x8D5
        if needle.type == X86_OP_REG:
            key = state[contracts.register(loop.key)] & ((1 << (width * 8)) - 1)
        else:
            key = needle.imm
        base = blocks.END - pad - count * width
        state.update({loop.base: base, loop.limit: n * loop.step, loop.offset: 0})
        values = b"".join((key if i in hits else key ^ 1).to_bytes(width, "little")
                          for i in range(count))
        expected = serial_vectors.run(reference, state, base, values)
        actual = serial_vectors.run(trial, state, base, values)
        detail = name, n, count, hits, pad
        hit = min(hits, default=-1)
        if count < n and hit < 0:
            assert expected[0] is None and actual == expected, detail
            return False
        assert actual[0] == expected[0] == (found if hit >= 0 else absent), detail
        assert {k: v for k, v in expected[2].items() if k not in SCRATCH} == {
            k: v for k, v in actual[2].items() if k not in SCRATCH}, detail
        if n < 8 + loop.single_pass or base >> 12 != (base + n * width - 1) >> 12:
            # Unicorn reports two extra aligned reads for an unaligned
            # operand spanning pages. Use the stock trace, including both.
            assert actual[1] == expected[1], detail
        else:
            assert actual[1] == read_trace(base, width, n, hit, single_pass=loop.single_pass), detail
        if control:
            wrong = serial_vectors.run(controls[control], state, base, values)
            if control == "page":
                assert wrong[0] is None and wrong[1][-1][0] == uc.UC_MEM_READ_UNMAPPED, detail
            elif control == "order":
                assert wrong[0] == found and wrong[2][loop.offset] != hit * loop.step, detail
            else:
                assert control == "flags" and wrong[:2] == actual[:2], detail
                assert {k for k in actual[2] if actual[2][k] != wrong[2][k]} == {"eflags"}, detail
        return True

    normal = faulted = 0
    for n, readable, hit in simd_cases():
        missing = width * (n - readable)
        for pad in (0, 1, 2, 3, missing + 3):
            # Preserve the base as more of the declared range becomes mapped.
            count = n if pad >= missing else readable
            hits = {hit, count - 1} if hit >= 0 else set()
            if compare(n, count, hits, pad - (count - readable) * width):
                normal += 1
            else:
                faulted += 1

    # Put every mask in block two, so bit zero cannot hit the scalar probe.
    start = 8 + loop.single_pass
    for pattern in range(256):
        hits = {start + j for j in range(8) if pattern & (1 << j)}
        assert compare(start + 8, start + 8, hits, 0)
    # The page edge belongs to the last byte, not the exclusive end.
    # Move a full page by one byte and the entire search must be scalar.
    page = 4096 // width
    for pad in (0, 1):
        for hits in (set(), {1, page-1}, {page-1}):
            assert compare(page, page, hits, pad)
    for n in (8, 0x7fffffff):
        assert not compare(n, 0, set(), 0)
    assert compare(0x7fffffff, 8, {7}, 0)
    assert compare(start, 2, {1}, 0, "page")
    assert compare(start, start, {2, 5}, 0, "order")
    assert compare(start, start, {3}, 0, "flags")
    return dict(width=width, step=loop.step, scale=loop.scale, normal=normal, faults=faulted,
                block_masks=256, page_edges=6, unreadable_first=2, maximum_count_hit=1,
                dynamic_controls=sorted(controls))


def simd_negatives(stock, new, name, site, damaged, controls, loop):
    """Damage each SIMD loop and require the shape verifier to reject it."""
    start = search.Reader(serial_vectors.dis, new, site[1]).target("jmp")
    seq = list(serial_vectors.dis.disasm(new[start:start + 256], start))
    stop = next(i for i in seq if i.mnemonic == "jmp" and i.operands[0].imm == site[3])
    code = [i for i in seq if i.address < stop.address]
    changes = {}
    if loop.single_pass:
        # Keep the loop body but admit one fewer element, fail to advance
        # past the probe, or compare the cursor with a different register.
        threshold = seq[0]
        advance = next(i for i in code if i.mnemonic == "add")
        equality = code[-2]
        assert equality.mnemonic == "cmp" and equality.operands[0].reg == equality.operands[1].reg
        assert threshold.imm_size == advance.imm_size == 1
        changes[threshold.address + threshold.imm_offset] = bytes([8 * loop.step])
        changes[advance.address + advance.imm_offset] = b"\x00"
        changes[equality.address + equality.modrm_offset] = bytes([equality.modrm ^ 1])
    # Loop back edge, match branch, BSF shift and the final stock CMP.
    for ins in code:
        if ins.mnemonic in ("jbe", "jne") and ins.address not in changes:
            changes[ins.address] = bytes([new[ins.address] ^ 1])
        if ins.mnemonic == "shr" and ins.op_str.endswith(", 1"):
            changes[ins.address + ins.size - 1] = b"\x02"
        if ins.mnemonic == "cmp" and "ptr [" in ins.op_str:
            changes[ins.address + ins.modrm_offset - 1] = bytes([new[ins.address + ins.modrm_offset - 1] ^ 1])
    # Three independent guests. Only alter the current site's private code
    # before its first execution. No mutant is ever written to disk.
    page = next(i for i in code if i.mnemonic == "jne")
    bsf = next(i for i in code if i.mnemonic == "bsf")
    assert page.imm_size == 1 and bsf.bytes == bytes.fromhex("450fbcd2")
    dynamic = {
        "page": (page.address + page.imm_offset, b"\x00"),  # fall through on page change
        "order": (bsf.address + 2, b"\xbd"),              # BSF -> BSR
        "flags": (code[-1].address, serial_vectors.clobber_flags(code[-1])),
    }
    for kind, (pc, change) in dynamic.items():
        controls[kind].uc.mem_write(blocks.B + pc, change)
        changes[pc] = change
    for pc, change in changes.items():
        damaged[pc:pc + len(change)] = change
        try:
            search.verify(serial_vectors.dis, stock, damaged, site, precise=True)
        except search.InvalidSearch:
            continue
        finally:
            damaged[pc:pc + len(change)] = new[pc:pc + len(change)]
        raise AssertionError((name, hex(pc), "accepted damaged SIMD loop"))
    return [hex(pc) for pc in changes]


def simd_sites(stock, new, scans, loops, simd, single_pass, report):
    """Exercise wide sites only when the linked image actually has them."""
    if not simd:
        return {}, {}
    reference, trial = serial_vectors.guest(stock, scans), serial_vectors.guest(new, scans)
    controls = {k: serial_vectors.guest(new, scans) for k in ("page", "order", "flags")}
    damaged = bytearray(new)
    rng = random.Random(27144646)
    proofs, negatives = {}, {}
    for name, site in scans.items():
        if name not in simd:
            continue
        loop = loops[site[1]]
        for image in (stock, new):
            for pc in (loop.hit, loop.miss):
                contracts.inspect(serial_vectors.dis, image, pc, contracts.SERIAL_SCRATCH, name)
        negatives[name] = simd_negatives(stock, new, name, site, damaged, controls, loop)
        report[name] = simd_verify(stock, name, site, loop, reference, trial, rng, controls)
        shape = (loop.size, loop.step, loop.scale)
        if shape not in proofs:
            proofs[shape] = block_proof(*shape, single_pass=single_pass)
    assert set(proofs) == SHAPES
    return proofs, negatives


def verify(stock, new, *, version="v17"):
    """Use the original image as the oracle and report the measured digest."""
    if not __debug__:
        raise RuntimeError("Assertions are required")
    assert version in V17_BUILDS
    candidate = RESEARCH[version]
    single_pass = version in SINGLE_PASS_BUILDS
    simd = contracts.simd_sites(version)
    assert build.digest(stock) == ORIGINAL and build.digest(new) == candidate
    scans = build.PRECISE_SCANS
    assert len(scans) == 36 and simd <= scans.keys()
    loops = {site[1]: search.verify(serial_vectors.dis, stock, new, site, precise=True)
             for site in scans.values()}
    assert {name for name, site in scans.items() if loops[site[1]].simd} == simd
    assert all(loop.single_pass == (single_pass and loop.simd) for loop in loops.values())
    quads = {name for name, site in scans.items() if loops[site[1]].lanes == 4}
    assert quads == (contracts.simd_sites("v19") if version == "v20" else set())
    scalar = {name: site for name, site in scans.items() if name not in simd}
    report, scalar_proofs = serial_vectors.scalar_sites(stock, new, scalar, loops, precise=True)
    proofs, negatives = simd_sites(stock, new, scans, loops, simd, single_pass, report)
    assert report.keys() == scans.keys()
    edges = serial_vectors.entries(stock, new, scans, loops, precise=True)
    scope = __doc__.strip()
    if single_pass:
        scope = (f"{version} consumes one probe then whole blocks of eight, reconstructs equality "
                 "flags and never rereads a key. The proof assumes live, ordinary mapped "
                 "memory, corresponding lane observations and dead scratch registers.")
    extra = {}
    if version == "v20":
        scope = ("Four- or eight-way unrolled original-width reads. The memory-step relation "
                 "pairs responses at each address and allows writes between successive reads. "
                 "It does not establish the game's scheduler or object lifetime contracts.")
        extra["quad"] = sorted(quads)
    if version in ("v19", "v20"):
        from . import ordered_reads
        by_name = {name: loops[site[1]] for name, site in scans.items()}
        extra["ordered_reads"] = ordered_reads.verify(by_name)
    return dict(stock=ORIGINAL, candidate=candidate, simd=sorted(simd), scalar=sorted(scalar),
                sites=report, proofs={str(k): v for k, v in proofs.items()},
                scalar_proofs=scalar_proofs, negative_sites=negatives, direct_entries=edges,
                scope=scope, **extra)


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(f).read_bytes() for f in __import__("sys").argv[1:])), indent=2))
