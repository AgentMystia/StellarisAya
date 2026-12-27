"""Check A's non-hot estimate in the final image, including all entry and exit edges."""
from argparse import ArgumentParser
from copy import deepcopy
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
import unicorn as uc

from patcher import build
from verification import band_native, band_paths as bp, blocks, bridge_layout
from verification import mutation_refinement_roots as original, piecewise_native, signed_all as ra
from verification import split_paths, split_roots, tangent_faults
from verification.register_machine import (Arena, DIS, code_at, compare, conjunction, disjunction,
                                           extend, inv, mismatches, smt, summary, walk, word)
from verification.root_flow import LOOPS, require, take
from . import band_cubic as candidate, band_cubic_math as math, band_first_check as first
from . import band_motion as common, band_quartic_check as extension


MATH = Path(__file__).with_name("band_cubic_math.json")
SITE = "root_a"
WIDTH = 1121
AT = extension.EXT
CACHE = AT+32
DIV = AT+39


def instruction_shape(image, row):
    p = row["positions"]
    require(take(DIS, image, p["linear"], "shr rdx, 0x12", "mov ebx, esi",
                 f"jmp {AT:#x}", "nop") == p["tangent"], "extended gate")
    require(take(DIS, image, AT, "lea eax, [rdx - 0x10000]", "mov esi, 0x2fe00", "sub esi, edx",
                 "imul eax, eax") == AT+16, "square")
    require(take(DIS, image, AT+16, "imul rax, rsi", "shr rax, 0x23", "sub edx, eax",
                 "add edx, 0x10000") == CACHE, "upper estimate")
    require(take(DIS, image, CACHE, "mov rsi, rdx", "mov edx, ebx", "mov eax, edi") == DIV,
            "first cached division")
    require(take(DIS, image, DIV, "div esi", "add rax, rsi", "mov rdx, rax", "shr rdx, 1",
                 "cmp rdx, rsi", f"jl {CACHE:#x}", "mov ebx, 0xb504f333",
                 f"jmp {LOOPS[SITE][-1]:#x}") == AT+65, "full terminal")


def projection(raw, old, image, shape):
    rows = deepcopy(shape["roots"])
    row = rows[SITE]
    instruction_shape(image, row)
    row["cubic"] = DIV
    rows["root_c"]["size"] += WIDTH-extension.OLD
    p = row["positions"]
    gate = p["linear"]
    pred = take(DIS, image, p["other"], "cmp esi, 2", f'je {p["tangent"]:#x}', "cmp esi, 8")
    take(DIS, image, pred, f"jb {gate:#x}")
    expected = bytearray(old)
    expected[gate:gate+12] = image[gate:gate+12]
    require(image[CACHE:AT+60] == old[p["cached"]:p["cached"]+28],
            "cached loop arithmetic or retry differs from Ra")
    padding = code_at(image, (build.CODE+extension.OLD, AT))
    require(all(i.mnemonic == "nop" for i in padding.values()), "unrecognized padding")
    edges = {gate+6: AT}
    actual = {}
    for name, info in rows.items():
        edges.update(ra.Profile.gates(image, name, info["positions"]))
        start = info["start"]
        code = code_at(image, (start, start+info["size"]))
        info["instructions"] = len(code)
        for op in code.values():
            if not op.group(CS_GRP_JUMP):
                continue
            require(op.operands[0].type == X86_OP_IMM, "indirect target")
            dst = op.operands[0].imm
            if (gate <= dst < gate+12 or build.CODE+extension.OLD <= dst < AT+65):
                actual[op.address] = dst
    require(actual == {pred: gate, gate+6: AT, AT+53: CACHE}, "unexpected incoming edge", actual)
    return extension.seal(raw, old, image, shape, rows, expected, AT+65, edges, WIDTH)


def symbolic(image, row, reject=None):
    p = row["positions"]
    output = LOOPS[SITE][-1]
    code = code_at(image, (p["entry"], p["tangent"]), (AT, AT+65))
    n = "rdi"
    group = disjunction(bp.bounds(n, 1 << 32, 2 << 32), bp.bounds(n, 3 << 32, 8 << 32))
    paths = {}
    with Arena() as arena:
        def obligation(name, pc, state, goals, domain="true"):
            runs = walk(arena, code, pc, set(goals), state)
            paths[name] = summary(runs)
            arena.check(name, conjunction(domain, mismatches(runs, goals)),
                        "sat" if reject == name else "unsat")

        # All other paths stop at unchanged instructions. Check that
        # exactly the approved upper words can reach the new code.
        start = split_paths.entry_state(SITE, True)
        start.gpr["rsi"] = f"(bvlshr {n} {word(1)})"
        start.flags = {}
        stops = {p[k] for k in ("low", "power", "wide", "cap", "linear", "tangent")}
        runs = walk(arena, code, p["entry"], stops, start)
        bad = [conjunction(x.condition, inv(group) if x.stop == p["linear"] else group) for x in runs]
        bad.append(inv(disjunction(*(x.condition for x in runs))))
        arena.check("reach", conjunction(bp.bounds(n, 8, 1 << 63), disjunction(*bad)))
        paths["reach"] = summary(runs)
        high = f"(bvlshr {n} {word(32)})"
        x = f"(bvlshr {n} {word(18)})"
        initial = split_paths.entry_state(SITE, True)
        initial.flags = {}
        initial.gpr.update(rsi=high, rbx=high, rdx=x, rax=extend(smt.extract(bp.minus(high, word(8)), 32), 32))
        obligation("initial", p["entry"], start,
                   {AT: ("true", initial)} | {pc: ("false", initial) for pc in stops if pc != p["linear"]}, group)
        # Check the fixed-point products separately so no polynomial
        # arithmetic or monotonicity property is assumed by the bit lift.
        d = bp.minus(smt.extract("rdx", 32), word(65536, 32))
        sq = extend(f"(bvmul {d} {d})", 32)
        factor = extend(bp.minus(word(196096, 32), smt.extract("rdx", 32)), 32)
        obligation("square", AT, bp.entry(), {AT+16: ("true", bp.entry(rax=sq, rsi=factor))})
        term = f"(bvlshr (bvmul rax rsi) {word(35)})"
        y = bp.minus(bp.plus("rdx", word(65536)), term)
        target = bp.entry(rax=term, rdx=extend(smt.extract(y, 32), 32))
        obligation("correction", AT+16, bp.entry(), {CACHE: ("true", target)})

        def division(value):
            state = split_paths.entry_state(SITE, True)
            state.gpr.update(rbx=high, rdx=high, rsi=value, rax=extend(smt.extract(n, 32), 32))
            state.flags = {}
            return state

        seed = split_paths.entry_state(SITE, True)
        seed.gpr.update(rbx=high, rdx="rdx")
        seed.flags = {}
        obligation("dividend", CACHE, seed, {DIV: ("true", division("rdx"))})
        after = division("rsi")
        after.gpr.update(rax="rax", rdx="rdx")
        amount = bp.plus("rax", "rsi")
        z = f"(bvlshr {amount} {word(1)})"
        done = bp.le("rsi", z)
        terminal = split_paths.entry_state(SITE, False)
        terminal.gpr.update(rax=amount, rdx=z)
        terminal.flags = compare(z, "rsi")
        width = conjunction(bp.bounds("rax", 0, 1 << 32), bp.bounds("rsi", 1, 1 << 32))
        obligation("terminal", DIV+2, after, {output: (done, terminal), DIV: (inv(done), division(z))}, width)
        return {"queries": arena.answers, "paths": paths}


class Probe(split_roots.Probe):
    def __init__(self, image, site, row):
        super().__init__(image, site, row)
        if site == SITE:
            address = blocks.B + row["cubic"]
            self.kind[address] = "cubic"
            self.vm.hook_add(uc.UC_HOOK_CODE, self.enter, begin=address, end=address)

    def check(self, n, label, site, state):
        observed = self.run(dict(state))
        short = self.counts["narrow"] + self.counts["cached"] + self.counts.get("cubic", 0)
        cost = short, self.counts["wide"] + self.iterations
        selected = site == SITE and (n >> 32) in math.HIGH
        expected = (math.compare(n)[1], 0) if selected else ra.Arithmetic.divisions(site, n)
        require(cost == expected and bool(self.counts.get("cubic", 0)) == selected,
                "wrong divider or count", site, label)
        return tuple(observed.items()), cost


def samples(raw, old, new, details, certificate):
    values = set(range(33)) | set(tangent_faults.witnesses())
    rng = Random(27144646)
    for i in range(1, 10):
        values.update((i << 32)+k for k in range(-6, 7))
        values.update((i << 32)+rng.getrandbits(32) for _ in range(96))
    values.update((1 << k)+d for k in range(36, 64) for d in (-1, 0, 1))
    values.add(certificate["first_bad_without_slack"]["n"])
    out = {}
    for site, (reg, *_) in LOOPS.items():
        stock = original.Run(raw, site)
        prior = original.Run(old, site)
        trial = Probe(new, site, details[site])
        a, b, x, y = [], [], [], []
        first.trace(prior, old, a, x)
        first.trace(trial, new, b, y)
        unchanged = reduced = 0
        for n in sorted(values):
            for seq in (a, b, x, y):
                seq.clear()
            state = blocks.registers(rng)
            state[reg] = n
            state["eflags"] |= rng.getrandbits(16) & (original.STATUS | 0x400)
            outcome, cost = trial.check(n, "cubic", site, state)
            require(stock.run(state) == prior.run(state) == dict(outcome) and
                    trial.faults == prior.faults == stock.faults, "changed terminal", site)
            if site == SITE and n >> 32 in math.HIGH:
                prior_count, count, _ = math.compare(n)
                saved = prior_count-count
                require(len(x) == prior_count and len(y) == count and cost == (count, 0)
                        and y[0][2] == math.estimate(n >> 18) and len(b) == len(a)+7-9*saved
                        and first.branches(old, a)-first.branches(new, b) == saved, "different cost")
                reduced += saved
            else:
                require(a == b and x == y, "unexpected path change", site)
                unchanged += 1
        out[site] = {"inputs": len(values), "same_addresses": unchanged, "fewer_divisions": reduced}
    return out


def controls(raw, new, details, certificate):
    row = details[SITE]
    unsafe = certificate["first_bad_without_slack"]["n"]
    tests = {}
    mutant = bytearray(new)
    for label, stage, n, at, payload in (
            ("no_slack", "square", unsafe, AT+7, (196608).to_bytes(4, "little")),
            ("factor", "square", 3 << 32, AT+15, b"\xc2"),
            ("shift", "correction", 3 << 32, AT+23, b"\x22")):
        end = at+len(payload)
        mutant[at:end] = payload
        try:
            instruction_shape(mutant, row)
        except ValueError as error:
            require(error.args[0] == "root instruction", "unexpected structural rejection")
        else:
            raise ValueError("accepted changed instruction", label)
        proof = symbolic(mutant, row, reject=stage)
        state = blocks.registers(Random(n)) | {"rdi": n}
        stock, bad = original.Run(raw, SITE), original.Run(new, SITE)
        bad.vm.mem_write(blocks.B+at, payload)
        a, b = stock.run(state), bad.run(state)
        require(a["rsi"] != b["rsi"], "wrong mutation witness", label)
        tests[label] = {"n": n, "pc": hex(at), "root": a["rsi"], "mutated": b["rsi"],
                        "solver": proof["queries"][stage]}
        mutant[at:end] = new[at:end]
    require(new == mutant, "unrestored counterexample")
    return tests


def verify(folder):
    product = folder / "stellaris"
    raw, old, new = (p.read_bytes() for p in (common.SOURCES["stock"], common.SOURCES["ra"], product))
    parent = json.loads(common.PROOFS["ra"].read_bytes())
    require(build.digest(raw) == parent["original"] == common.IMAGES["stock"] and
            build.digest(old) == parent["candidate"] == common.IMAGES["ra"] and
            build.digest(new) == candidate.EXPECTED, "unexpected build")
    cert = math.certificate()
    require(cert == json.loads(MATH.read_bytes()), "different cubic certificate")
    layout = projection(raw, old, new, parent["layout"])
    details = layout["roots"]
    lifted = symbolic(new, details[SITE])
    positive = samples(raw, old, new, details, cert)
    negative = controls(raw, new, details, cert)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        before = json.loads(MATH.with_name("band_first_proof.json").read_bytes())["native"]
        cpp = MATH.with_name("band_first_endpoints.cpp")
        trial = band_native.fixture(work/"cubic", product, candidate.EXPECTED, WIDTH,
                                    cpp=cpp, inputs=before["calls"]//6)
        require(common.native.sha_file(cpp) == before["source"] and trial["runner"] == before["stock"]["runner"]
                and trial["sites"] == before["stock"]["sites"], "different endpoint checker")
        frames = bridge_layout.native_frames(work/"frames", raw, new, layout)
        faults = piecewise_native.contexts(work, {"stock": common.SOURCES["stock"], "cubic": product},
                                           {"cubic": details})
        cuts = work/"cuts"
        cuts.mkdir()
        forced = ra.native_cuts(cuts, {"stock": common.SOURCES["stock"], "retry": product},
                                details, identity=candidate.EXPECTED)
    require(faults["native"] == parent["faults"]["native"] and forced == parent["forced_native"],
            "changed signal context")
    return {"original": parent["original"], "candidate": candidate.EXPECTED, "parent": parent["candidate"],
            "parent_proof": common.native.sha_file(common.PROOFS["ra"]), "layout": layout,
            "arithmetic": common.native.sha_file(MATH), "paths": lifted, "samples": positive,
            "controls": negative, "native": trial, "frames": frames, "faults": faults,
            "forced_native": forced}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    opts = cli.parse_args()
    result = verify(opts.folder.resolve())
    encoded = (json.dumps(result, indent=1, sort_keys=True)+"\n").encode()
    if opts.receipt:
        require(encoded == opts.receipt.read_bytes(), "different cubic proof")
    else:
        with (opts.folder/"proof.json").open("xb") as out:
            out.write(encoded)
    print(result["candidate"], result["samples"], result["controls"])
