"""Recheck the 35 changed bytes at each First entry, including the new ADC."""
from argparse import ArgumentParser
from copy import deepcopy
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from capstone.x86_const import X86_OP_IMM

from patcher import build, composed
from verification import band_native, band_paths as bp, blocks, bridge_layout, inplace_closure
from verification import mutation_refinement_roots as original, piecewise_native, signed_all as ra
from verification import tangent_faults
from verification.register_machine import (Arena, DIS, code_at, conjunction, extend, mismatches,
                                           smt, summary, walk, word)
from verification.root_flow import LOOPS, require, take
from . import band_adjust as arithmetic, band_adjusted as candidate
from . import band_first, band_first_check as first, band_motion as common


HERE = Path(__file__).resolve().parent
PARENT = HERE / "band_first_proof.json"
MATH = HERE / "band_adjust_math.json"
PREVIOUS = common.BUILD / "aya-mutation-proof/first-1/stellaris"


class Registers(bp.Registers):
    def copy(self):
        return Registers(dict(self.gpr), dict(self.flags), self.shift)

    def execute(self, arena, instruction):
        if instruction.mnemonic != "adc":
            return super().execute(arena, instruction)
        dst, imm = instruction.operands
        require(instruction.reg_name(dst.reg) == "esi" and dst.size == 4 and
                imm.type == X86_OP_IMM and imm.size == 4 and "cf" in self.flags, "unsupported ADC")
        carry = f"(ite {self.flags['cf']} {word(1, 32)} {word(0, 32)})"
        total = bp.plus(bp.plus(self.reg("esi"), word(imm.imm, 32)), carry)
        self.put(arena, "esi", total)
        self.flags = {}
        self.shift = None


def shape_site(image, name, row):
    pc = row["positions"]["tangent"]
    n = LOOPS[name][0]
    low = "e"+n[1:]
    require(take(DIS, image, pc, "mov edx, esi", f"imul rsi, {n}, {arithmetic.MULTIPLIER:#x}",
                 "shr rsi, 0x2d", f"cmp {low}, {arithmetic.THRESHOLD-arithmetic.START:#x}",
                 "adc esi, 0xc34f", f"mov eax, {low}") == pc+27, "adjusted seed")
    require(take(DIS, image, pc+27, "div esi", "add eax, esi", "mov edx, eax", "shr edx, 1") == pc+35,
            "narrow terminal")
    take(DIS, image, pc+35, "cmp rdx, rsi", f'jl {row["positions"]["again"]:#x}')


def projection(old, new, layout):
    expected = bytearray(old)
    changed = deepcopy(layout)
    for name, row in changed["roots"].items():
        start = row["positions"]["tangent"]
        require(row["first"] == start+24, "wrong parent divider")
        shape_site(new, name, row)
        before = code_at(old, (start, start+35))
        after = code_at(new, (start, start+35))
        require(len(after) == len(before)+1 and not any(i.mnemonic.startswith("j") for i in after.values()),
                "changed branch count")
        row["instructions"] += 1
        row["first"] = start+27
        expected[start:start+35] = new[start:start+35]
    require(expected == new, "changed file byte outside three seed regions")
    width = changed["size"]
    require(width == first.WIDTH, "unexpected layout")
    transfers = {int(k, 16): int(v, 16) for group in ("transfers", "embedded")
                 for k, v in layout[group].items()}
    bridge_layout.tail_entries(new, build.CODE+width, transfers)
    sites = composed.sites("v24e") | {"tail": ("tail", build.RX_END, build.CODE+width, 0, 0)}
    references = json.loads(json.dumps(inplace_closure.data_references(new, sites)))
    require(references == layout["references"], "changed data references")
    return changed


def symbolic(image, name, row, reject=None):
    n = LOOPS[name][0]
    at = row["positions"]["tangent"]
    code = code_at(image, (at, at+35))
    paths = {}
    with Arena() as arena:
        def obligation(key, pc, start, stop, goal, domain):
            runs = walk(arena, code, pc, {stop}, Registers(start.gpr, {}))
            paths[key] = summary(runs)
            expr = mismatches(runs, {stop: ("true", goal)})
            arena.check(key, conjunction(domain, expr), "sat" if reject == key else "unsat")

        product = f"(bvmul {n} {word(arithmetic.MULTIPLIER)})"
        delta = bp.predicate(bp.le(word(arithmetic.THRESHOLD), n))
        uncorrected = bp.plus(f"(bvlshr {product} {word(45)})", word(50000))
        target = bp.entry(rax=extend(smt.extract(n, 32), 32), rdx=word(2),
                          rsi=bp.minus(uncorrected, delta))
        # The old high-word proof gives ESI=2 and an intact n. RDX can
        # even be arbitrary here. CMP must provide the CF consumed by ADC.
        obligation("seed", at, bp.entry(rsi=word(2)), at+27, target,
                   bp.bounds(n, arithmetic.START, arithmetic.END))
        limits = first.ranges()
        require(limits["max_sum"] < (1 << 32), "narrow add overflow")
        total = bp.plus("rax", "rsi")
        goal = bp.entry(rax=total, rdx=f"(bvlshr {total} {word(1)})")
        domain = conjunction(bp.bounds("rsi", limits["min_divisor"], limits["max_divisor"]+1),
                             bp.bounds("rax", 0, limits["max_quotient"]+1))
        # Compare right before CMP, which replaces every arithmetic flag.
        obligation("sum", at+29, bp.entry(), at+35, goal, domain)
        return {"queries": arena.answers, "paths": paths}


def expected_cost(site, n):
    if n >> 32 != 2:
        return ra.Arithmetic.divisions(site, n)
    _, new, _ = arithmetic.compare(n)
    return new, 0


class Probe(first.Probe):
    def check(self, n, label, site, state):
        result = self.run(dict(state))
        small = sum(self.counts[k] for k in ("narrow", "cached", "first", "repeat"))
        big = self.counts["wide"] + self.iterations
        require(expected_cost(site, n) == (small, big), "different measured division count", site)
        require(self.counts["first"] == int(n >> 32 == 2) and
                self.counts["repeat"] == (small-1 if n >> 32 == 2 else 0), "wrong branch")
        return tuple(result.items()), (small, big)


def witnesses(raw, old, new, details, proof):
    values = set(range(33)) | set(tangent_faults.witnesses())
    edges = set(proof["first_witnesses"].values())
    edges.update((arithmetic.START, arithmetic.END, proof["early_correction_counterexample"],
                  arithmetic.THRESHOLD, 100000**2, 100000**2+200000))
    edges.update(h*first.WORD for h in (1, 3, 4, 5, 6, 7, 8, 1 << 29))
    for edge in edges:
        values.update(range(edge-5, edge+6))
    results = {}
    for name, (reg, *_) in LOOPS.items():
        stock, previous, trial = original.Run(raw, name), original.Run(old, name), Probe(new, name, details[name])
        a, b, low, high = [], [], [], []
        first.trace(previous, old, a, low)
        first.trace(trial, new, b, high)
        fewer = same_code = 0
        for n in sorted(values):
            for seq in (a, b, low, high):
                seq.clear()
            state = blocks.registers(Random(n)) | {reg: n}
            state["eflags"] |= original.STATUS | 0x400
            result, _ = trial.check(n, "adjusted", name, state)
            require(dict(result) == stock.run(state) == previous.run(state)
                    and trial.faults == previous.faults == stock.faults, "different terminal state", name, n)
            if n >> 32 != 2:
                require(a == b and low == high, "unrelated address change")
                same_code += 1
                continue
            old_count, new_count, _ = arithmetic.compare(n)
            diff = old_count-new_count
            require(len(low) == old_count and len(high) == new_count and
                    low[0][2]-high[0][2] == int(n >= arithmetic.THRESHOLD) and
                    len(b) == len(a)+1-9*diff and first.branches(old, a)-first.branches(new, b) == diff,
                    "budget mismatch", name, n)
            fewer += diff
        results[name] = {"cases": len(values), "identical_code": same_code, "saved_divisions": fewer}
    return results


def controls(raw, new, details, cert):
    result = {}
    mutant = bytearray(new)
    early = cert["early_correction_counterexample"]
    for site, row in details.items():
        gate = row["positions"]["tangent"]
        edits = (("too_soon", "seed", early, gate+15, (early-arithmetic.START).to_bytes(4, "little")),
                 ("bias", "seed", 100000**2, gate+21, (49998).to_bytes(4, "little")),
                 ("doubling", "sum", 100000**2, gate+34, b"\xe2"))
        for label, key, n, pc, altered in edits:
            stop = pc+len(altered)
            mutant[pc:stop] = altered
            try:
                shape_site(mutant, site, row)
            except ValueError as exc:
                require(exc.args[0] == "root instruction", "incorrect rejection")
            else:
                raise ValueError("missed instruction mutation", label)
            checked = symbolic(mutant, site, row, reject=key)
            original_result = original.Run(raw, site)
            trial = original.Run(new, site)
            trial.vm.mem_write(blocks.B + pc, altered)
            state = blocks.registers(Random(n)) | {LOOPS[site][0]: n}
            a, b = original_result.run(state), trial.run(state)
            changed = [key for key in a if a[key] != b[key]]
            require(changed, "missing concrete counterexample")
            result[site+"/"+label] = {"pc": hex(pc), "n": n, "changed": changed,
                                      "solver": checked["queries"][key]}
            mutant[pc:stop] = new[pc:stop]
    require(mutant == new, "unrestored input")
    return result


def verify(folder):
    product = folder/"stellaris"
    raw, old, new = (p.read_bytes() for p in (common.SOURCES["stock"], PREVIOUS, product))
    prior = json.loads(PARENT.read_bytes())
    require(build.digest(raw) == prior["original"] == common.IMAGES["stock"]
            and build.digest(old) == prior["candidate"] == band_first.EXPECTED
            and build.digest(new) == candidate.EXPECTED, "unexpected source image")
    certificate = arithmetic.certificate()
    require(certificate == json.loads(MATH.read_bytes()), "different arithmetic certificate")
    layout = projection(old, new, prior["layout"])
    details = layout["roots"]
    queries = {k: symbolic(new, k, d) for k, d in details.items()}
    vectors = witnesses(raw, old, new, details, certificate)
    negative = controls(raw, new, details, certificate)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        cpp = HERE / "band_first_endpoints.cpp"
        count = prior["native"]["calls"]//6
        trial = band_native.fixture(work/"adjust", product, candidate.EXPECTED, first.WIDTH, cpp=cpp, inputs=count)
        require(trial["runner"] == prior["native"]["stock"]["runner"] and
                trial["sites"] == prior["native"]["stock"]["sites"] and
                common.native.sha_file(cpp) == prior["native"]["source"], "changed native runner")
        frames = bridge_layout.native_frames(work/"frames", raw, new, layout)
        faults = piecewise_native.contexts(work, {"stock": common.SOURCES["stock"], "adjusted": product},
                                           {"adjusted": details})
        cuts = work / "cuts"
        cuts.mkdir()
        forced = ra.native_cuts(cuts, {"stock": common.SOURCES["stock"], "retry": product},
                                details, identity=candidate.EXPECTED)
    require(faults["native"] == prior["faults"]["native"] and forced == prior["forced_native"],
            "different fault state")
    return {"candidate": candidate.EXPECTED, "original": prior["original"], "parent": prior["candidate"],
            "parent_proof": common.native.sha_file(PARENT), "arithmetic": common.native.sha_file(MATH),
            "paths": queries, "layout": layout, "samples": vectors, "controls": negative,
            "frames": frames, "faults": faults, "forced_native": forced, "native": trial}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    options = cli.parse_args()
    data = verify(options.folder.resolve())
    encoded = (json.dumps(data, sort_keys=True, indent=1) + "\n").encode()
    if options.receipt:
        require(encoded == options.receipt.read_bytes(), "changed adjusted proof")
    else:
        with (options.folder/"proof.json").open("xb") as f:
            f.write(encoded)
    print(data["candidate"], data["samples"], len(data["controls"]))
