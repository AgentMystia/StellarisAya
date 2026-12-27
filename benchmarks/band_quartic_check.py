"""Bind the integer quartic certificate to each final, direct 27144646 helper."""
from __future__ import annotations

from argparse import ArgumentParser
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack_into
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

from patcher import build, composed, unwind
from verification import band_native, band_paths as proof, blocks, bridge_layout, inplace_closure
from verification import mutation_refinement_roots as vm, signed_all as predecessor
from verification import piecewise_native, split_roots, tangent_faults
from verification.register_machine import (Arena, DIS, code_at, compare, conjunction, extend,
                                           mismatches, smt, summary, walk, word)
from verification.root_flow import LOOPS, START, require, take
from . import band_motion as common, band_polynomial as polynomial, band_quartic as patch


WIDTH = 1328
OLD = 1051
EXT = build.CODE + 1056
COEFF = polynomial.choose()
CERT = Path(__file__).with_name("band_polynomial.json")


def locations(shape):
    result = deepcopy(shape["roots"])
    for i, (name, row) in enumerate((k, result[k]) for k in LOOPS):
        row["poly"] = EXT + 96*i
        if name == "root_c":
            row["size"] += WIDTH - OLD
    return result


def shape_site(image, site, row):
    tangent, middle, _, div, end = proof.specification(site, row)
    at = row["poly"]
    coef = COEFF
    low, high = ("edi", "ebx") if site == "root_a" else ("ecx", "r10d")
    require(take(DIS, image, tangent, "shr edx, 2", f"mov esi, {coef.b:#x}", "sub esi, edx",
                 f"jmp {at:#x}", "nop") == middle, "initial transfer", site)
    require(take(DIS, image, at, "imul rsi, rdx", f"imul rax, rdx, {coef.linear:#x}",
                 "shr rsi, 0x23", f"mov edx, {coef.c:#x}", "sub edx, esi") == at + 22,
            "first product", site)
    require(take(DIS, image, at+22, "imul rsi, rdx", f"movabs rdx, {coef.constant:#x}",
                 "add rax, rdx", "add rsi, rax", "shr rsi, 0x2b") == at+46,
            "quartic", site)
    require(take(DIS, image, at+46, "mov edx, esi", "imul edx, esi", "lea eax, [rdx + rsi]",
                 f"cmp {low}, eax", "lea eax, [rsi + rsi + 1]", "sbb eax, 0", f"cmp {low}, edx",
                 "sbb esi, 0", "dec edx", f"cmp {low}, edx", "sbb eax, 0", f"jmp {div+5:#x}") == at+80,
            "terminal corrections", site)
    take(DIS, image, div, "div esi", "add rax, rsi", "mov rdx, rax", "shr rdx, 1",
         "cmp rdx, rsi", f'jl {row["positions"]["cached"]:#x}',
         f"mov {high}, 0xb504f333", f"jmp {end:#x}")
    return {tangent + 10: at, at + 75: div+5}


def symbolic(image, site, row, reject=None):
    n = LOOPS[site][0]
    high = "rbx" if site == "root_a" else "r10"
    tangent, middle, cached, div, end = proof.specification(site, row)
    at = row["poly"]
    code = code_at(image, (tangent, middle-2), (at, at+80),
                   (div+5, div+5+(21 if site == "root_a" else 22)))
    c = COEFF
    checks = {}
    with Arena() as arena:
        checks["reach"] = proof.reach(arena, image, site, row)

        def obligation(key, pc, start, targets, domain="true"):
            paths = walk(arena, code, pc, set(targets), start)
            checks[key] = summary(paths)
            arena.check(key, conjunction(domain, mismatches(paths, targets)),
                        "sat" if key == reject else "unsat")

        def low(value):
            return smt.extract(value, 32)

        def multiply(a, b):
            return f"(bvmul {a} {b})"

        def shr(a, b, bits=64):
            return f"(bvlshr {a} {word(b, bits)})"

        def delta(bound, sub):
            return extend(proof.minus(word(bound, 32), sub), 32)

        initial = proof.entry(rdx=n, rsi=word(2))
        x = shr(low(n), 2, 32)
        front = proof.entry(rdx=extend(x, 32), rsi=delta(c.b, x))
        obligation("x", tangent, initial, {at: ("true", front)})

        # These straight-line cuts use independent input symbols. Integer
        # range checks discharge all wrap/truncation obligations at joins.
        w = shr(multiply("rsi", "rdx"), 35)
        first = proof.entry(rax=multiply("rdx", word(c.linear)), rsi=w, rdx=delta(c.c, low(w)))
        obligation("w", at, proof.entry(), {at+22: ("true", first)})
        base = proof.plus("rax", word(c.constant))
        p = shr(proof.plus(multiply("rsi", "rdx"), base), 43)
        second = proof.entry(rax=base, rdx=word(c.constant), rsi=p)
        obligation("p", at+22, proof.entry(), {at+46: ("true", second)})
        sq = extend(low(multiply("rsi", "rsi")), 32)
        obligation("square_word", at+46, proof.entry(), {at+51: ("true", proof.entry(rdx=sq))})

        limits = polynomial.ranges(c)
        max_p = limits["p_max"]
        domain = conjunction(proof.bounds(n, polynomial.START, polynomial.STOP),
                             proof.bounds("rsi", limits["p_min"], max_p+1),
                             proof.bounds("rdx", 1, (1 << 32) - max_p))
        full = proof.plus("rdx", word(polynomial.START))
        r = proof.minus("rsi", proof.predicate(proof.lt(n, full)))
        z = proof.minus("rsi", proof.predicate(proof.lt(proof.plus(n, word(1)), full)))
        added = proof.predicate(proof.le(proof.plus(full, "rsi"), n))
        target = proof.entry(rax=proof.plus(proof.plus("rsi", z), added), rdx=z, rsi=r)
        target.gpr[high] = word(0xb504f333)
        target.flags = compare(z, r)
        obligation("terminal", at+51, proof.entry(),
                   {cached: ("false", proof.entry()), end: ("true", target)}, domain)
        return {"queries": arena.answers, "paths": checks}


def projection(raw, old, image, shape):
    """Independently reconstruct every changed file byte relative to Ra."""
    require(len(old) == len(image) and shape["size"] == OLD, "unexpected image extent")
    details = locations(shape)
    expected = bytearray(old)
    cursor = build.CODE + OLD
    redirects = {}
    targets = {k: [] for k in LOOPS}
    for site in LOOPS:
        row = details[site]
        gate = row["positions"]["tangent"]
        expected[gate:gate+17] = image[gate:gate+17]
        maps = predecessor.Profile.gates(image, site, row["positions"])
        for pc, dst in (maps | shape_site(image, site, row)).items():
            require(pc not in redirects, "shared transfer")
            redirects[pc] = dst
        gap = code_at(image, (cursor, row["poly"]))
        require(all(op.mnemonic == "nop" for op in gap.values()), "unexpected alignment bytes")
        cursor = row["poly"] + 80
        start = row["start"]
        code = code_at(image, (start, start+row["size"]))
        row["instructions"] = len(code)
        for i in code.values():
            if not i.group(CS_GRP_JUMP):
                continue
            require(i.operands[0].type == X86_OP_IMM, "indirect jump")
            address = i.operands[0].imm
            for key, info in details.items():
                at = info["positions"]["tangent"]
                if at <= address < at+17:
                    require(address == at and i.mnemonic == "je", "bypass of high-word test")
                    targets[key].append(i.address)
            if build.CODE+OLD <= address < build.CODE+WIDTH:
                require(redirects.get(i.address) == address, "unapproved branch to new tail")
    for site, row in details.items():
        pc = take(DIS, image, row["positions"]["other"], "cmp esi, 2")
        require(targets[site] == [pc], "wrong upper-word cut", site)
    return seal(raw, old, image, shape, details, expected, cursor, redirects, WIDTH)


def seal(raw, old, image, shape, details, expected, cursor, redirects, width):
    """Check the same RX extension and preserved unwind rules for a supplied block map."""
    stop = build.CODE + width
    require(cursor == stop <= build.LIMIT and not any(old[build.CODE+OLD:stop]), "tail placement")
    expected[build.CODE+OLD:stop] = image[build.CODE+OLD:stop]
    stock, baseline, final = (ELFFile(BytesIO(blob)) for blob in (raw, old, image))
    table = baseline["e_shoff"] + baseline.get_section_index(".text.sre") * baseline["e_shentsize"]
    segment = baseline["e_phoff"] + 3 * baseline["e_phentsize"]
    pack_into("<Q", expected, table + 32, width)
    pack_into("<QQ", expected, segment + 32, stop-build.RX_START, stop-build.RX_START)
    index = unwind.index(baseline)
    require(index == unwind.index(final) and index[:-3] == unwind.index(stock), "unwind keys")
    fde = baseline.get_section_by_name(".eh_frame.sre")
    off = fde["sh_offset"] + dict(index)[details["root_c"]["start"]] - unwind.META
    pack_into("<I", expected, off + 12, details["root_c"]["size"])
    require(expected == image, "change outside certified bytes")
    data = final.get_section_by_name(".eh_frame.sre")
    cfi = CallFrameInfo(BytesIO(data.data()), data.data_size, unwind.META,
                        final.get_dwarf_info().structs, for_eh_frame=True)
    _, *frames, _ = cfi.get_entries()
    base, c = unwind._info(stock)
    caller = c._parse_entry_at(dict(index)[START]-base)
    state = unwind._state(caller, LOOPS["root_a"][1])
    require(state[0] == 128, "caller depth")
    for name, frame, (pc, slot) in zip(LOOPS, frames, index[-3:], strict=True):
        row = details[name]
        require(isinstance(frame, FDE) and frame["initial_location"] == pc == row["start"]
                and frame["address_range"] == row["size"] and unwind.META+frame.offset == slot
                and frame.lsda_pointer is None, "frame extent", name)
        require(unwind._state(caller, LOOPS[name][1]) == unwind._state(caller, LOOPS[name][-1]) == state
                and all(unwind._state(frame, pos) == state for pos in range(pc, pc+row["size"])),
                "unwind rule", name)
    extra = predecessor.Profile.embedded(image, stop, details)
    require(redirects.keys().isdisjoint(extra), "overlapping rel32 records")
    bridge_layout.tail_entries(image, stop, redirects | extra)
    sites = composed.sites("v24e")
    require(json.loads(json.dumps(inplace_closure.frames(image, sites))) == shape["edges"],
            "changed frame entries")
    incoming = predecessor.Profile.incoming(image, {}, other=inplace_closure.guarded(sites))
    require(incoming == shape["incoming"]["bridge"], "changed external transfer")
    refs = inplace_closure.data_references(image, sites | {"tail": ("tail", build.RX_END, stop, 0, 0)})
    return {"roots": details, "size": width, "code": build.CODE, "old_frames": len(index)-3,
            "new_frames": len(index), "metadata": shape["metadata"], "references": refs,
            "transfers": {hex(pc): hex(dst) for pc, dst in redirects.items()},
            "embedded": {hex(pc): hex(dst) for pc, dst in extra.items()}}


class Arithmetic:
    @staticmethod
    def divisions(site, n):
        return (0, 0) if n >> 32 == 2 else predecessor.Arithmetic.divisions(site, n)

    @staticmethod
    def instructions(site, n):
        before = predecessor.Arithmetic.instructions(site, n)
        return before + (26 - 9*sum(predecessor.Arithmetic.divisions(site, n)) if n >> 32 == 2 else 0)


def intervals():
    """Independently check the terminal identity on each feasible (r,k,p) cell."""
    limits = polynomial.ranges(COEFF)
    inputs = pieces = 0
    for r in range(92681, 113512):
        sq = r*r
        lo = max(sq, polynomial.START)
        hi = min(sq + 2*r, polynomial.STOP-1)
        inputs += len({n for n in (lo, sq+1, sq+r-1, sq+r, sq+r+1, sq+2*r-1, hi) if lo <= n <= hi})
        for term, low, high in ((0, 0, r-1), (1, r, 2*r-1), (2, 2*r, 2*r)):
            first, last = max(lo, sq+low), min(hi, sq+high)
            if first > last:
                continue
            left, right = COEFF.seed(first), COEFF.seed(last)
            require(r <= left <= right <= r+1 and (term != 0 or right == r)
                    and (term != 2 or left == r+1), "uncovered comparison cell", r)
            for p in range(left, right+1):
                require(limits["p_min"] <= p <= limits["p_max"], "seed out of range")
                for n in (first, last):
                    total = 2*r + term
                    require((r+term)*r <= n < (r+term+1)*r and
                            polynomial.terminal(n, p) == (r, total, total//2),
                            "different terminal quotient", r, p, n)
                pieces += 1
    require(inputs == 145812, "native endpoint count")
    return {"native_inputs_per_site": inputs, "terminal_cells": pieces}


def controls(raw, image, details):
    tests = {}
    mutant = bytearray(image)
    for site, (reg, *_) in LOOPS.items():
        info = details[site]
        pc = info["poly"]
        start = info["positions"]["tangent"]
        original = vm.Run(raw, site)
        for key, address, delta in (("x", start+2, 1), ("w", pc+14, 1), ("p", pc+45, 1),
                                    ("square_word", pc+50, 6), ("terminal", pc+74, 1)):
            mutant[address] ^= delta
            try:
                shape_site(mutant, site, info)
            except ValueError as exc:
                require(exc.args[0] == "root instruction", "unrelated mutation rejection")
            else:
                raise ValueError("changed operand accepted", site, key)
            result = symbolic(mutant, site, info, reject=key)
            other = vm.Run(image, site)
            other.vm.mem_write(blocks.B + address, bytes([mutant[address]]))
            mutant[address] ^= delta
            for n in (100000**2+200000, 100000**2, 100000**2+100000, polynomial.START,
                      polynomial.STOP-1, 103622**2, 103622**2-1):
                state = blocks.registers(Random(27144646)) | {reg: n}
                a, b = original.run(state), other.run(state)
                if a != b:
                    tests[site + "/" + key] = {"pc": hex(address), "n": n,
                                              "changed": [k for k in a if a[k] != b[k]],
                                              "solver": result["queries"][key]}
                    break
            else:
                raise ValueError("no concrete mismatch for mutation", site, key)
    require(mutant == image, "unrestored local mutation")
    return tests


def native(work, path, expected, count):
    cpp = Path(__file__).resolve().with_name("band_quartic_endpoints.cpp")
    old = band_native.fixture(work/"original", common.SOURCES["stock"], common.IMAGES["stock"],
                              0, cpp=cpp, inputs=count)
    new = band_native.fixture(work/"trial", path, expected, WIDTH, cpp=cpp, inputs=count)
    require(old["runner"] == new["runner"] and old["sites"] == new["sites"]
            and old["code_bytes"] + WIDTH == new["code_bytes"], "different endpoint fixtures")
    return {"source": common.native.sha_file(cpp), "stock": old, "direct": new, "calls": count*6}


def verify(folder):
    path = (folder / "stellaris").resolve(strict=True)
    raw, old, image = (p.read_bytes() for p in (common.SOURCES["stock"], common.SOURCES["ra"], path))
    expected = patch.EXPECTED
    require(build.digest(raw) == common.IMAGES["stock"] and build.digest(old) == common.IMAGES["ra"]
            and build.digest(image) == expected, "unexpected image")
    certificate = polynomial.proof()
    require(certificate == json.loads(CERT.read_bytes()), "changed arithmetic certificate")
    receipts = intervals()
    parent = json.loads(common.PROOFS["ra"].read_bytes())
    require(parent["candidate"] == common.IMAGES["ra"] and parent["original"] == common.IMAGES["stock"],
            "inherited identity")
    layout = projection(raw, old, image, parent["layout"])
    details = layout["roots"]
    paths = {name: symbolic(image, name, details[name]) for name in LOOPS}
    rejected = controls(raw, image, details)
    witnesses = split_roots.samples() | set(tangent_faults.witnesses())
    for cutoff in (polynomial.START, polynomial.STOP, 100000**2, 100000**2+200000):
        witnesses.update(range(cutoff-32, cutoff+33))
    samples, _ = split_roots.compare(raw, image, details, sorted(witnesses),
                                    arithmetic=Arithmetic, guarded=True)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        result = native(work, path, expected, receipts["native_inputs_per_site"])
        frames = bridge_layout.native_frames(work/"frames", raw, image, layout)
        faults = piecewise_native.contexts(work, {"stock": common.SOURCES["stock"], "direct": path},
                                           {"direct": details})
        cuts = work / "cuts"
        cuts.mkdir()
        forced = predecessor.native_cuts(cuts, {"stock": common.SOURCES["stock"], "retry": path},
                                         details, identity=expected)
        require(forced == parent["forced_native"] and faults["native"] == parent["faults"]["native"],
                "changed exception observations")
    require(path.read_bytes() == image, "candidate changed during checks")
    return {"original": common.IMAGES["stock"], "candidate": expected, "parent": common.IMAGES["ra"],
            "parent_proof": common.native.sha_file(common.PROOFS["ra"]), "layout": layout,
            "certificate": common.native.sha_file(CERT), "intervals": receipts, "paths": paths,
            "controls": rejected, "samples": samples, "native": result,
            "frames": frames, "faults": faults, "forced_native": forced}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    args = cli.parse_args()
    data = verify(args.folder.resolve())
    encoded = (json.dumps(data, sort_keys=True, indent=1) + "\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "changed direct certificate")
    else:
        with (args.folder/"proof.json").open("xb") as stream:
            stream.write(encoded)
    print(data["candidate"], data["intervals"], len(data["controls"]), data["native"]["calls"])
