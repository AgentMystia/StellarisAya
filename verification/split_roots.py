"""Replay all register, exception and layout obligations for split roots."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, V24K, V24E, build, composed, inplace, split_roots as split
from . import blocks, bridge_layout as layout, bridge_roots as bridge, inplace_closure
from . import mutation_refinement_roots as roots, piecewise_native, piecewise_roots as previous
from . import split_layout, split_paths, split_seed as model, tangent_faults
from .root_flow import LOOPS, require


class Probe(roots.Run):
    def __init__(self, image, site, row):
        super().__init__(image, site, iteration_pc=LOOPS[site][3]+5)
        if "signed_retry" in row:
            pc = blocks.B + row["signed_retry"] + 8
            self.vm.hook_add(uc.UC_HOOK_CODE, self.step, begin=pc, end=pc)
        self.kind = {}
        for name in ("narrow", "wide", "cached"):
            pc = blocks.B+row[name]
            self.kind[pc] = name
            self.vm.hook_add(uc.UC_HOOK_CODE, self.enter, begin=pc, end=pc)

    def enter(self, vm, pc, size, context):
        self.counts[self.kind[pc]] += 1

    def run(self, state):
        self.counts = dict.fromkeys(self.kind.values(), 0)
        return super().run(state)


def samples():
    extras = {n+d for n in (model.TOP, model.SWITCH, 1 << 62) for d in range(-64, 64)}
    return set(previous.samples()) | set(tangent_faults.witnesses()) | extras


def compare(raw, image, details, values, *, arithmetic=model, guarded=False):
    results, counts = {}, {}
    for name, (reg, *_) in LOOPS.items():
        old = roots.Run(raw, name)
        new = Probe(image, name, details[name])
        rng = Random(bench.SEED)
        fewer, faults, peak = 0, 0, 0
        widths = counts[name] = {}
        for n in values:
            state = blocks.registers(rng) | {reg: n}
            state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
            a, b = old.run(state), new.run(state)
            require(a == b and old.faults == new.faults, "observation", name, n)
            narrow, wide, cached = (new.counts[k] for k in ("narrow", "wide", "cached"))
            require(not narrow or 8 <= n < model.WORD, "low word", n)
            end = roots.SIGN if guarded else model.TOP
            require(not wide or model.WIDE <= n < end, "high word", n)
            require(not cached or model.WORD <= n < model.WIDE or end <= n < roots.SIGN,
                    "cached high word", n)
            tiny = 2 <= n < 8 and name != "root_a" if arithmetic is model else 6 <= n < 8
            require(not new.iterations or n >= roots.SIGN or tiny and not guarded,
                    "unexpected signed path", n)
            widths[n] = (narrow+cached, new.iterations+wide)
            require(widths[n] == arithmetic.divisions(name, n), "division counts", name, n, widths[n])
            answer, v9 = bench.calculate(n, "v9")
            steps = sum(widths[n])
            require((answer is None) == bool(old.faults) and (answer is None or b["rsi"] == answer)
                    and steps <= v9 <= old.iterations and steps <= trial.linear_count(n),
                    "answer or cost", name, n)
            faults += int(bool(old.faults))
            fewer += int(steps < v9)
            if n < roots.SIGN:
                peak = max(peak, steps)
        results[name] = dict(inputs=len(values), exceptions=faults, fewer_than_v9=fewer,
                             maximum_positive_seen=peak)
    return results, counts


def controls(raw, image, details, *, profile=split_layout):
    results = {}
    for site, (reg, a, *_) in LOOPS.items():
        row = details[site]
        _, body = previous.decode(image, site, None, row["start"], row["size"],
                                  expected=profile.specification(site))
        inline = list(layout.DIS.disasm(image[a:inplace.ROOTS[site][2]], a))
        def instruction(ops, mnemonic, text=None):
            item, = [x for x in ops if x.mnemonic == mnemonic and (text is None or x.op_str == text)]
            return item
        sign = instruction(inline, "jns")
        lead = instruction(inline+body, "or")
        p = row["positions"]
        shift = next(i for i in body if i.address >= p["power"] and i.op_str == "rdx, cl")
        power = instruction([i for i in body if i.address >= p["near"]], "shl", "eax, cl")
        linear = instruction(body, "lea", "edx, [rsi + 0x40000000]")
        if profile is not split_layout:
            tiny = instruction(inline, "lea", f"eax, [{reg} + 0xd]")
            low = (3, tiny.address+tiny.disp_offset, b"\x0c")
        elif site == "root_a":
            tiny = instruction(inline, "lea", "eax, [rdi + rdi*2 + 0x18]")
            low = (3, tiny.address+tiny.disp_offset, b"\x16")
        else:
            tiny = instruction(inline, "shr", "esi, 2")
            low = (4, tiny.address+tiny.imm_offset, b"\x03")
        witnesses = [
            ("tiny", *low),
            ("rounding", roots.MASK-1, sign.address, b"\xeb"),
            ("fault flags", roots.MASK-1, lead.address, bytes.fromhex("48 31 d2")),
            ("low power", 256, power.address+power.modrm_offset, bytes([power.modrm ^ 8])),
            ("high power", 3 << 39, shift.address, b"\x90"),
            ("tangent", 100000**2, p["tangent"]+instruction(body, "imul").imm_offset,
             (175921860).to_bytes(4, "little")),
            ("upper", 1 << 62, linear.address+linear.disp_offset, ((1 << 30)-1).to_bytes(4, "little")),
            ("cap", roots.ROOT_LIMIT**2, p["cap"]+1, (model.P-1).to_bytes(4, "little")),
        ]
        old = roots.Run(raw, site)
        for key, n, pc, wrong in witnesses:
            state = blocks.registers(Random(bench.SEED)) | {reg: n}
            runner = Probe(image, site, row)
            runner.vm.mem_write(blocks.B+pc, wrong)
            left, right = old.run(state), runner.run(state)
            changed = [k for k in left if left[k] != right[k]]
            require(changed and (key != "fault flags" or changed == ["eflags"]),
                    "failed mutation", site, key)
            results[site+"/"+key] = dict(n=n, changed=changed)
        for key, n, pc, wrong, target in [
                ("dividend", 8, instruction(body, "xor").address, b"\x90\x90", row["narrow"]),
                ("sum", 1 << 62, row["cached"]+2, b"\x90", row["cached"])]:
            state = blocks.registers(Random(bench.SEED)) | {reg: n}
            runner = Probe(image, site, row)
            runner.vm.mem_write(blocks.B+pc, wrong)
            require(old.run(state)["rsi"] == bench.calculate(n, "stock")[0], "stock answer", n)
            try:
                runner.run(state)
            except ValueError as exc:
                require(exc.args[0] == "unexpected exit" and runner.faults == [0] and
                        runner.vm.reg_read(blocks.REG["rip"]) == blocks.B+target, "wrong fault")
            else:
                raise ValueError("missing fault", site, key)
            results[site+"/"+key] = dict(n=n, spurious_fault=hex(target))
    return results


def trace(raw, image, *, arithmetic=model):
    measured = previous.trace(image, "linear")
    stock = previous.trace(raw, "stock")
    for k, counts in measured.items():
        for name, count, a in zip(LOOPS, counts, stock[k], strict=True):
            n = int(k)
            require(count <= a, "instruction increase", name, n, count)
            if n < roots.SIGN:
                require(count == arithmetic.instructions(name, n), "instruction count", name, n, count)
            if 2 <= n < roots.SIGN:
                require(count <= previous.instruction_count(n, "v9")+int(name == "root_c"),
                        "more instructions than v9", name, n)
    return measured


def verify(raw, image, *, full=False):
    require(build.digest(image) == split.EXPECTED, "different split image")
    shape = layout.shape(raw, bridge.linear_image(raw), image, full=full, profile=split_layout)
    values = samples()
    if full:
        norm, history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq, _ in rows.values() for n in seq)
    vectors, counts = compare(raw, image, shape["roots"], sorted(values))
    result = dict(original=ORIGINAL, base=V24K, linear=V24E, candidate=split.EXPECTED,
                  layout=shape, proof=model.proof(), registers=split_paths.verify(raw, image, shape["roots"]),
                  vectors=vectors, controls=controls(raw, image, shape["roots"]), traces=trace(raw, image))
    if full:
        sites = composed.sites("v24e") | {"tail": ("tail", build.RX_END, build.CODE+shape["size"], 0, 0)}
        result.update(history=history, cases=bench.table(rows, counts)[1], kernel=bridge.kernel(raw, image),
                      references=inplace_closure.data_references(image, sites))
    return result


def check_directory(source, folder):
    product = folder/"stellaris"
    raw, image = source.read_bytes(), product.read_bytes()
    result = verify(raw, image, full=True)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        result["frames"] = layout.native_frames(work/"frames", raw, image, result["layout"])
        paths = {"stock": source.resolve(), "split": product.resolve()}
        result["faults"] = piecewise_native.contexts(work, paths, {"split": result["layout"]["roots"]})
    require(product.read_bytes() == image, "candidate changed")
    return result


def checked_build(source, folder):
    split.build_from_stock(source.read_bytes(), folder)
    result = check_directory(source, folder)
    data = (json.dumps(result, indent=1, sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as stream:
        stream.write(data)
    return result, data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original", type=Path)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--replay", action="store_true")
    args = cli.parse_args()
    folder = args.folder.resolve()
    if args.replay:
        result = check_directory(args.original, folder)
        report = (folder/"proof.json").read_bytes()
        require(json.loads(report) == json.loads(json.dumps(result)), "receipt mismatch")
    else:
        result, report = checked_build(args.original, folder)
    print("split", result["candidate"], "proof", build.digest(report))
