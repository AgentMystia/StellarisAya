"""Certify First's split hot DIV and its two unchanged arithmetic domains."""
from argparse import ArgumentParser
from copy import deepcopy
import json
from math import isqrt
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM

from patcher import build
from verification import band_native, band_paths as bp, blocks, bridge_layout, piecewise_native, register_paths
from verification import mutation_refinement_roots as original, signed_all as ra
from verification import split_paths, split_roots, tangent_faults
from verification.register_machine import (Arena, DIS, State, code_at, compare, conjunction, disjunction,
                                           extend, inv, mismatches, smt, summary, walk, word)
from verification.root_flow import LOOPS, require, take
from . import band_first as candidate, band_motion as common, band_quartic_check as extension


WIDTH = 1329
WORD = 1 << 32
TANGENT = 175921861
START, STOP = WORD, 8*WORD


def ranges():
    """Prove DIV is defined for every reachable estimate, including retries.

    For P=100000 or 131072, the real affine seed is at least
    (n+P^2)/(2P), hence >= sqrt(n) by AM-GM. Floor preserves the
    lower bound r. Repeated y' = floor((y + n//y)/2) stays >= r and
    strictly decreases while y>r. Every dividend is at most STOP-1.
    """
    scale = 1 << 45
    require((TANGENT-1)*200000 < scale <= TANGENT*200000, "tangent lower bound")
    upper_product = TANGENT*(3*WORD-1)
    require(upper_product < (1 << 63), "signed product overflow")
    lower = isqrt(START)
    upper = max((upper_product >> 45)+50000, ((STOP-1) >> 18)+65536)
    quotient = (STOP-1)//lower
    require(7 < lower <= upper < WORD and upper + quotient < WORD,
            "DIV quotient, divisor or sum width")
    return {"min_divisor": lower, "max_divisor": upper, "max_quotient": quotient,
            "max_sum": upper+quotient, "max_product": upper_product, "max_edx": 7,
            "affected_inputs": STOP-START, "first_only_savings": {"root_a": 3, "root_b": 2, "root_c": 2}}


def locations(shape):
    details = deepcopy(shape["roots"])
    for i, name in enumerate(LOOPS):
        row = details[name]
        a = name == "root_a"
        middle = extension.EXT + 96*i
        again = middle + (41 if a else 44)
        row["positions"].update(middle=middle, cached=middle + (8 if a else 9), again=again)
        row.update(first=row["positions"]["tangent"]+24, cached=middle+(15 if a else 17),
                   repeat=again+10, limit=again+(31 if a else 37))
        if name == "root_c":
            row["size"] += WIDTH-extension.OLD
    return details


def shape_site(image, site, row):
    pos = row["positions"]
    low, high = ("edi", "ebx") if site == "root_a" else ("ecx", "r10d")
    restore = () if site == "root_a" else ("mov r10d, 0xb504f333",)
    linear, tangent, middle, cached, again = (pos[k] for k in ("linear", "tangent", "middle", "cached", "again"))
    finish = f"jmp {LOOPS[site][-1]:#x}"
    ordinary = ("div esi", "add rax, rsi", "mov rdx, rax", "shr rdx, 1", "cmp rdx, rsi")
    hot = ("mov edx, 2", f"mov eax, {low}")
    leave = (*ordinary, f"jl {again:#x}", *restore, finish)
    require(take(DIS, image, linear, "shr rdx, 0x12", f"jmp {middle:#x}", "nop", "nop", "nop") == tangent,
            "non-hot entry")
    require(take(DIS, image, tangent, f"imul rsi, rdx, {TANGENT:#x}", "shr rsi, 0x2d",
                 "add esi, 0xc350", *hot) == row["first"], "hot seed")
    padding = ("nop",)*3 if site == "root_a" else ()
    require(take(DIS, image, row["first"], *leave, *padding) == pos["low"], "first terminal")
    require(take(DIS, image, middle, "add edx, 0x10000", f"mov {high}, esi") == cached and
            take(DIS, image, cached, "mov rsi, rdx", f"mov edx, {high}", f"mov eax, {low}") == row["cached"],
            "relocated setup")
    require(take(DIS, image, row["cached"], *ordinary, f"jl {cached:#x}", f"mov {high}, 0xb504f333",
                 finish) == again, "relocated terminal")
    require(take(DIS, image, again, "mov rsi, rdx", *hot) == row["repeat"] and
            take(DIS, image, row["repeat"], *leave) == row["limit"], "hot retry")
    return {linear+4: middle, tangent+38: again}


def projection(raw, old, new, shape):
    require(len(old) == len(new) and shape["size"] == extension.OLD, "base mapping")
    details = locations(shape)
    expected, edges, small = bytearray(old), {}, {}
    cursor = build.CODE + extension.OLD
    for site in LOOPS:
        row = details[site]
        p = row["positions"]
        a, b = p["linear"], p["low"]
        expected[a:b] = new[a:b]
        padding = code_at(new, (cursor, p["middle"]))
        require(all(i.mnemonic == "nop" for i in padding.values()), "invalid alignment")
        cursor = row["limit"]
        for pc, dst in (ra.Profile.gates(new, site, p) | shape_site(new, site, row)).items():
            require(pc not in edges, "duplicate transfer")
            edges[pc] = dst
        before = take(DIS, new, p["other"], "cmp esi, 2")
        require(take(DIS, new, before, f'je {p["tangent"]:#x}', "cmp esi, 8") == before+5,
                "different predecessor")
        small[before] = p["tangent"]
        small[before+5] = p["linear"]
        small[row["cached"]+14] = p["cached"]
        small[row["repeat"]+14] = p["again"]
    # Direct branch targets in both the new and old helpers. The independent
    # rel32 scanner below also checks external jumps, relocations and symbols.
    actual = {}
    for name, row in details.items():
        code = code_at(new, (row["start"], row["start"]+row["size"]))
        row["instructions"] = len(code)
        for ins in code.values():
            if not ins.group(CS_GRP_JUMP):
                continue
            require(ins.operands[0].type == X86_OP_IMM, "indirect control flow")
            dst = ins.operands[0].imm
            if (build.CODE + extension.OLD <= dst < build.CODE + WIDTH or
                    any(d["positions"]["linear"] <= dst < d["positions"]["low"] for d in details.values())):
                actual[ins.address] = dst
    wanted = small | {pc: dst for pc, dst in edges.items() if dst >= build.CODE+extension.OLD}
    require(actual == wanted, "unexpected direct entry", actual, wanted)
    result = extension.seal(raw, old, new, shape, details, expected, cursor, edges, WIDTH)
    return result | {"entries": {hex(pc): hex(dst) for pc, dst in actual.items()}}


def symbolic(image, site, info, reject=()):
    n, gate, _, wide, _, end = LOOPS[site]
    p = info["positions"]
    first, cached, repeat = (info[k] for k in ("first", "cached", "repeat"))
    code, _ = register_paths.root_code(image, site)
    code.update(code_at(image, (info["start"], p["low"]), (p["middle"], info["limit"])))
    group = bp.bounds(n, START, STOP)
    hot = bp.bounds(n, 2*WORD, 3*WORD)
    normal = conjunction(group, inv(hot))
    high = f"(bvlshr {n} {word(32)})"
    low = extend(smt.extract(n, 32), 32)
    original = State.entry()
    initial = split_paths.Registers(original.gpr, original.flags)
    fast = split_paths.entry_state(site, True)
    fast.flags = {}
    fast.gpr["rsi"] = n if site == "root_b" else f"(bvlshr {n} {word(1)})"
    paths = {}

    def at_div(y, specialized):
        expected = split_paths.entry_state(site, True)
        expected.flags = {}
        expected.gpr.update(rax=low, rdx=high, rsi=y)
        if not specialized:
            expected.gpr["rbx" if site == "root_a" else "r10"] = high
        return expected

    with Arena() as arena:
        def check(key, start, state, goals, domain):
            runs = walk(arena, code, start, set(goals), state)
            paths[key] = summary(runs)
            arena.check(key, conjunction(domain, mismatches(runs, goals)), "sat" if key in reject else "unsat")

        # Check A's EBX constant and C's R11 address directly from the
        # original inline gate. There is no precondition on incoming R10.
        excluded = {wide+5, end, p["cold"], info["signed_retry"]}
        check("entry", gate, initial, {info["start"]: ("true", fast)} |
              {pc: ("false", fast) for pc in excluded}, group)
        stops = {p[k] for k in ("linear", "tangent", "low", "power", "cap", "wide")}
        runs = walk(arena, code, info["start"], stops, fast)
        wrong = []
        for item in runs:
            domain = {p["linear"]: normal, p["tangent"]: hot}.get(item.stop, inv(group))
            wrong.append(conjunction(item.condition, inv(domain)))
        wrong.append(inv(disjunction(*(run.condition for run in runs))))
        arena.check("high_word", conjunction(bp.bounds(n, 8, 1 << 63), disjunction(*wrong)))
        paths["high_word"] = summary(runs)
        seed = bp.plus(f"(bvlshr (bvmul {n} {word(TANGENT)}) {word(45)})", word(50000))
        linear = bp.plus(f"(bvlshr {n} {word(18)})", word(65536))
        excluded = {p[k] for k in ("low", "power", "cap", "wide")}
        check("seeds", info["start"], fast, {first: (hot, at_div(seed, True)),
              cached: (normal, at_div(linear, False))} | {pc: ("false", fast) for pc in excluded}, group)

        amount = bp.plus("rax", "rsi")
        z = f"(bvlshr {amount} {word(1)})"
        stop = bp.le("rsi", z)
        final = split_paths.entry_state(site, False)
        final.gpr.update(rax=amount, rdx=z)
        final.flags = compare(z, "rsi")
        width = conjunction(bp.bounds("rax", 0, WORD), bp.bounds("rsi", 1, WORD))
        for key, pc, retry, specialized in (("first", first, repeat, True), ("repeat", repeat, repeat, True),
                                            ("ordinary", cached, cached, False)):
            state = at_div("rsi", specialized)
            state.gpr.update(rax="rax", rdx="rdx")
            check(key, pc+2, state, {end: (stop, final), retry: (inv(stop), at_div(z, specialized))},
                  conjunction(hot if specialized else normal, width))
        return {"queries": arena.answers, "paths": paths}


class Probe(split_roots.Probe):
    def __init__(self, image, site, info):
        super().__init__(image, site, info)
        for key in ("first", "repeat"):
            pc = blocks.B + info[key]
            self.kind[pc] = key
            self.vm.hook_add(uc.UC_HOOK_CODE, self.enter, begin=pc, end=pc)

    def check(self, n, label, site, state):
        result = self.run(dict(state))
        short = sum(self.counts[k] for k in ("first", "repeat", "cached", "narrow"))
        wide = self.iterations + self.counts["wide"]
        require((short, wide) == ra.Arithmetic.divisions(site, n), "division count", label, site)
        require(self.counts["first"] == int(n >> 32 == 2) and
                self.counts["repeat"] == (short-1 if n >> 32 == 2 else 0), "high-word dispatch", site)
        return tuple(result.items()), (short, wide)


def trace(reader, image, path, divisors):
    def observe(machine, pc, size, data):
        addr = pc-blocks.B
        path.append(addr)
        if image[addr:addr+2] == b"\xf7\xf6":  # div esi
            divisors.append(tuple(machine.reg_read(blocks.REG[k]) for k in ("rdx", "rax", "rsi")))
    reader.vm.hook_add(uc.UC_HOOK_CODE, observe)


def branches(image, path):
    return sum(image[a] in (0xe9, 0xeb) or 0x70 <= image[a] <= 0x7f or
               (image[a] == 0x0f and 0x80 <= image[a+1] <= 0x8f) for a in path)


def witnesses(raw, old, new, details):
    samples = set(range(33)) | set(tangent_faults.witnesses())
    for h in (*range(1, 10), (1 << 29)-1, 1 << 29, 0x5a82799a, 1 << 31):
        samples.update((h << 32)+d for d in range(-4, 5))
    gen = Random(27144646)
    for h in range(1, 8):
        samples.update((h << 32)+gen.getrandbits(32) for _ in range(96))
    samples.update(100000**2 + d for d in (0, 1, 99999, 100000, 199999, 200000))
    results = {}
    for site, (reg, *_) in LOOPS.items():
        stock = original.Run(raw, site)
        prior = original.Run(old, site)
        trial = Probe(new, site, details[site])
        a, b, div_a, div_b = [], [], [], []
        trace(prior, old, a, div_a)
        trace(trial, new, b, div_b)
        unchanged = hot = again = 0
        for n in sorted(samples):
            for seq in (a, b, div_a, div_b):
                seq.clear()
            state = blocks.registers(gen) | {reg: n}
            state["eflags"] |= gen.getrandbits(16) & (original.STATUS | 0x400)
            current, _ = trial.check(n, "first", site, state)
            require(stock.run(state) == prior.run(state) == dict(current) and
                    stock.faults == prior.faults == trial.faults, "register or fault", site, n)
            require(div_a == div_b and branches(old, a) == branches(new, b),
                    "different divider operands or branches", site, n)
            dispatch = n >> 32
            if dispatch not in range(1, 8):
                require(a == b, "changed cold instruction address", site, n)
                unchanged += 1
            saving = (3 if site == "root_a" else 2) if dispatch == 2 else 0
            require(len(a) == len(b)+saving, "unexpected dynamic cost", site, n)
            hot += dispatch == 2
            again += dispatch == 2 and len(div_b) > 1
        require(0 < again < hot and unchanged > 0, "missing path")
        results[site] = {"cases": len(samples), "identical_addresses": unchanged,
                         "hot": hot, "retried": again}
    return results


def controls(image, details):
    samples = {}
    changed = bytearray(image)
    for site, (reg, *_) in LOOPS.items():
        row = details[site]
        p = row["positions"]
        for name, at, n, queries in (("first", p["tangent"]+18, 100000**2, ("seeds",)),
                                      ("retry", p["again"]+4, 2*WORD, ("first", "repeat")),
                                      ("linear", p["middle"]+2, WORD, ("seeds",))):
            changed[at] ^= 1
            try:
                shape_site(changed, site, row)
            except ValueError as exc:
                require(exc.args[0] == "root instruction", "unexpected rejection", exc.args)
            else:
                raise ValueError("changed operand accepted")
            report = symbolic(changed, site, row, reject=queries)
            state = blocks.registers(Random(n)) | {reg: n}
            operands = []
            for blob in (image, changed):
                probe = original.Run(image, site)
                probe.vm.mem_write(blocks.B+at, bytes([blob[at]]))
                seen = []
                trace(probe, blob, [], seen)
                probe.run(state)
                operands.append(seen)
            index = int(name == "retry")
            require(operands[0][index] != operands[1][index], "unchanged DIV input", site, name)
            samples[site + "/" + name] = {"pc": hex(at), "n": n,
                                            "operands": [list(s[index]) for s in operands],
                                            "solver": {k: report["queries"][k] for k in queries}}
            changed[at] ^= 1
    require(changed == image, "unrestored control")
    return samples


def native(work, product):
    cpp = Path(__file__).resolve().with_name("band_first_endpoints.cpp")
    count = 838795
    stock = band_native.fixture(work/"original", common.SOURCES["stock"], common.IMAGES["stock"],
                                0, cpp=cpp, inputs=count)
    first = band_native.fixture(work/"trial", product, candidate.EXPECTED, WIDTH, cpp=cpp, inputs=count)
    require(stock["runner"] == first["runner"] and stock["sites"] == first["sites"] and
            stock["code_bytes"] + WIDTH == first["code_bytes"], "different native payload")
    return {"source": common.native.sha_file(cpp), "stock": stock, "first": first, "calls": count*6}


def verify(folder):
    path = folder / "stellaris"
    raw, old, new = (p.read_bytes() for p in (common.SOURCES["stock"], common.SOURCES["ra"], path))
    require(build.digest(raw) == common.IMAGES["stock"] and build.digest(old) == common.IMAGES["ra"]
            and build.digest(new) == candidate.EXPECTED, "unexpected images")
    inherited = json.loads(common.PROOFS["ra"].read_bytes())
    require(inherited["original"] == common.IMAGES["stock"] and inherited["candidate"] == common.IMAGES["ra"],
            "wrong predecessor")
    shape = projection(raw, old, new, inherited["layout"])
    details = shape["roots"]
    proofs = {k: symbolic(new, k, row) for k, row in details.items()}
    samples = witnesses(raw, old, new, details)
    negatives = controls(new, details)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        tests = native(work, path)
        frames = bridge_layout.native_frames(work/"frames", raw, new, shape)
        faults = piecewise_native.contexts(work, {"stock": common.SOURCES["stock"], "first": path},
                                           {"first": details})
        cuts = work / "cuts"
        cuts.mkdir()
        forced = ra.native_cuts(cuts, {"stock": common.SOURCES["stock"], "retry": path},
                                details, identity=candidate.EXPECTED)
    require(forced == inherited["forced_native"] and faults["native"] == inherited["faults"]["native"],
            "different exception context")
    return {"candidate": candidate.EXPECTED, "original": common.IMAGES["stock"], "parent": common.IMAGES["ra"],
            "parent_proof": common.native.sha_file(common.PROOFS["ra"]), "layout": shape,
            "arithmetic": ranges(), "paths": proofs, "samples": samples, "controls": negatives,
            "native": tests, "frames": frames, "faults": faults, "forced_native": forced}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    options = cli.parse_args()
    data = verify(options.folder.resolve())
    payload = (json.dumps(data, sort_keys=True, indent=1) + "\n").encode()
    if options.receipt:
        require(payload == options.receipt.read_bytes(), "changed First proof")
    else:
        with (options.folder/"proof.json").open("xb") as f:
            f.write(payload)
    print(data["candidate"], data["samples"], len(data["controls"]), data["native"]["calls"])
