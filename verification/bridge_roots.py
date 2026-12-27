"""Build and audit the independent K + hybrid root product from stock."""
from argparse import ArgumentParser
import json
from math import isqrt
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, V24E, V24K, bridge_roots as bridge, composed, inplace
from . import blocks, bridge_layout as layout, bridge_paths, inplace_closure, insert_exact
from . import linear_roots, mutation_refinement_roots as roots, piecewise_roots as previous
from . import piecewise_seed as arithmetic, register_paths, tangent_faults, word_update
from .root_flow import LOOPS, require, take


def seed(n):
    require(0 <= n < roots.WORD, "integer word")
    if n < 8 or n >= roots.SIGN:
        return linear_roots.seed(n)
    if n < 32:
        h = (n.bit_length()-1)//2
        return (n >> (h+2)) | (1 << h)
    return arithmetic.seed(n, "divide")


def divisions(n):
    """Pairs of actual DIV and IDIV counts, including a first #DE."""
    if n < 2 or n >= roots.SIGN:
        return 0, bench.calculate(n, "stock")[1]
    y = seed(n)
    r, limit = bench.calculate(n, "v9")
    require(1 <= r <= y <= linear_roots.seed(n) <= n//2 and y < 1 << 32, "estimate", n)
    for steps in range(1, limit+1):
        z = (y+n//y)//2
        if z >= y:
            require(y == r and steps <= min(trial.linear_count(n), 6), "convergence", n)
            return (steps, 0) if n >= 8 else (0, steps)
        y = z
    raise ValueError("more divisions than v9", n)


def instructions(site, n):
    """From the guard to TEST. The caller handles signed negative inputs."""
    require(site in LOOPS and 0 <= n < roots.SIGN, "nonnegative input")
    if n < 2:
        return 4+int(site == "root_c")
    if n < 8:
        return 20-int(site == "root_b")
    h = n >> 32
    setup = 20 if h == 2 else 25 if h >= 8 else 21
    return setup-int(site == "root_b")+9*divisions(n)[0]


def proof():
    arithmetic_certificate = arithmetic.proof()
    for n in range(2, 32):
        r = isqrt(n)
        v = 1 << ((n.bit_length()+1)//2)
        require(r <= seed(n) <= min((v+n//v)//2, linear_roots.seed(n), n//2), "small seed", n)
        if n < 8:
            require(seed(n) == r and divisions(n) == (0, 1), "tiny IDIV", n)
        else:
            require(seed(n) == (v+n//v)//2 and divisions(n)[1] == 0, "power DIV", n)
        for site in LOOPS:
            for model in ("stock", "v9"):
                count = previous.instruction_count(n, model)+int(site == "root_c")
                require(instructions(site, n) <= count, "tiny cost", site, n, model)
    # A positive stock divisor starts at floor(n/2). After j updates
    # it is >= floor(n/2^(j+1)); floor(n/4)+1 is a stronger bound
    # after one. At n>=32 that first update still exceeds floor(sqrt(n)).
    # For n>=2^35 the second update exceeds the root as well.
    for lo, old_width, setup, minimum in ((32, 16, 21, 3), (1 << 32, 15, 21, 3),
                                           (8 << 32, 15, 25, 4)):
        factor = 1 << (minimum-1)
        require(lo >= factor**2*2 and (lo//factor)**2 > lo, "stock lower bound")
        require(setup-6 <= (old_width-9)*minimum and setup-19 <= old_width-9,
                "positive per-path cost", lo)
    return dict(small=30, powers=[4, 8], inherited=arithmetic_certificate,
                signed=linear_roots.proof()["linear"], positive_limit=6)


class Probe(roots.Run):
    def __init__(self, image, site, short):
        super().__init__(image, site, iteration_pc=LOOPS[site][3]+5)
        take(layout.DIS, image, short, "div esi")
        self.vm.hook_add(uc.UC_HOOK_CODE, self.step_short, begin=blocks.B+short, end=blocks.B+short)

    def step_short(self, *_):
        self.short += 1

    def run(self, state):
        self.short = 0
        return super().run(state)


def compare(raw, image, details, values):
    results, counts = {}, {}
    for name, (reg, *_) in LOOPS.items():
        old = roots.Run(raw, name)
        trial_run = Probe(image, name, details[name]["short"])
        rng = Random(bench.SEED)
        fewer, exceptions, maximum = 0, 0, 0
        for n in values:
            state = blocks.registers(rng) | {reg: n}
            state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
            a, b = old.run(state), trial_run.run(state)
            require(a == b and old.faults == trial_run.faults, "register or fault", name, n)
            widths = trial_run.short, trial_run.iterations
            require(counts.setdefault(n, widths) == widths == divisions(n), "widths", name, n)
            answer, v9 = bench.calculate(n, "v9")
            require((answer is None) == bool(old.faults) and (answer is None or b["rsi"] == answer)
                    and sum(widths) <= v9 <= old.iterations, "answer or cost", name, n)
            fewer += int(sum(widths) < v9)
            exceptions += int(bool(old.faults))
            if n < roots.SIGN:
                maximum = max(maximum, sum(widths))
        results[name] = dict(inputs=len(values), exceptions=exceptions, fewer_than_v9=fewer,
                             maximum_positive_seen=maximum)
    return results, counts


def trace(raw, image):
    measured = previous.trace(image, "linear")
    reference = previous.trace(raw, "stock")
    for k, counts in measured.items():
        for site, calls, old in zip(LOOPS, counts, reference[k], strict=True):
            n = int(k)
            require(calls <= old, "instruction increase", site, n, old, calls)
            if n < roots.SIGN:
                require(calls == instructions(site, n), "trace formula", site, n, calls)
    return measured


def controls(raw, image, details):
    results = {}
    for site, (reg, a, _, wide, *_) in LOOPS.items():
        row = details[site]
        _, body = previous.decode(image, site, None, row["start"], row["size"],
                                  expected=layout.specification(site))
        inline = list(layout.DIS.disasm(image[a:inplace.ROOTS[site][2]], a))
        def op(ops, mnemonic, text=None):
            i, = [x for x in ops if x.mnemonic == mnemonic and (text is None or x.op_str == text)]
            return i
        shift = op(body, "shr", "rdx, cl")
        imul = op(body, "imul")
        high = op(body, "shr", "rsi, 0x1f")
        sign = op(inline, "jns")
        lead = op(inline, "or")
        low = op(inline, "shr", "esi, 2")
        witnesses = [
            ("tiny", 4, low.address+low.imm_offset, b"\x03"),
            ("signed", roots.MASK-1, sign.address, b"\xeb"),
            ("fault flags", roots.MASK-1, lead.address, bytes.fromhex("48 31 d2")),
            ("tangent", 100000**2, imul.address+imul.imm_offset, (175921860).to_bytes(4, "little")),
            ("power", 3 << 39, shift.address, b"\x90"),
            ("high", (1 << 32)+1, high.address+high.imm_offset, b"\x1e"),
        ]
        old = roots.Run(raw, site)
        for name, n, pc, wrong in witnesses:
            state = blocks.registers(Random(bench.SEED)) | {reg: n}
            trial_run = Probe(image, site, row["short"])
            trial_run.vm.mem_write(blocks.B+pc, wrong)
            left, right = old.run(state), trial_run.run(state)
            delta = [k for k in left if left[k] != right[k]]
            require(delta, "undetected mutation", site, name)
            if name == "fault flags":
                require(delta == ["eflags"] and left["rip"] == blocks.B+wide+5, "fault witness")
            results[site+"/"+name] = dict(n=n, changed=delta)
        # Shrinking the 33-bit sum triggers a spurious zero-divisor fault.
        state = blocks.registers(Random(bench.SEED)) | {reg: 1 << 62}
        require(old.run(state)["rsi"] == 1 << 31, "stock large result")
        trial_run = Probe(image, site, row["short"])
        trial_run.vm.mem_write(blocks.B+op(body, "add", "rax, rsi").address, b"\x90")
        try:
            trial_run.run(state)
        except ValueError as exc:
            require(exc.args[0] == "unexpected exit" and trial_run.faults == [0] and
                    trial_run.vm.reg_read(blocks.REG["rip"]) == blocks.B+row["short"], "wrong fault")
        else:
            raise ValueError("missing fault", site)
        results[site+"/sum"] = dict(n=1 << 62, spurious_fault=hex(row["short"]))
    return results


def kernel(raw, image):
    """Replay the five inherited proofs and bind them to the final executable."""
    k = bytearray(raw)
    for _, a, b, *_ in register_paths.KERNEL.values():
        k[a:b] = image[a:b]
    require(bench.digest(k) == V24K, "kernel identity")
    k = bytes(k)
    proofs = register_paths.verify(raw, k, roots=False)
    final = {s: register_paths.insert(image, s) for s in inplace.INSERT}
    final["word_update"] = register_paths.update(image)
    require(final == proofs["proofs"]["final"] and word_update.frame(k) == word_update.frame(image)
            and k[word_update.START:word_update.END] == image[word_update.START:word_update.END],
            "inherited paths or frame changed")
    return dict(original=ORIGINAL, candidate=bench.digest(image), paths=proofs,
                insert=insert_exact.verify(raw, image), words=word_update.verify(raw, k, "R"))


def linear_image(raw):
    with TemporaryDirectory() as tmp:
        return composed.make(Path(tmp), raw, "v24e")


def verify(raw, image, *, linear=None, full=True):
    require(bench.digest(image) == bridge.EXPECTED, "H digest")
    if linear is None:
        linear = linear_image(raw)
    shape = layout.shape(raw, linear, image, full=full)
    values = set(previous.samples()) | set(tangent_faults.witnesses())
    if full:
        norm, history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq, _ in rows.values() for n in seq)
    stats, counts = compare(raw, image, shape["roots"], sorted(values))
    result = dict(original=ORIGINAL, base=V24K, linear=V24E, candidate=bridge.EXPECTED,
                  layout=shape, proof=proof(), registers=bridge_paths.verify(raw, image, shape["roots"]),
                  vectors=stats, controls=controls(raw, image, shape["roots"]), traces=trace(raw, image))
    if full:
        sites = composed.sites("v24e") | {"tail": ("tail", layout.build.RX_END, layout.build.CODE+
                                               shape["size"], 0, 0)}
        result.update(history=history, cases=bench.table(rows, {"bridge": counts})[1],
                      kernel=kernel(raw, image), references=inplace_closure.data_references(image, sites))
    return result


def check_directory(source, folder):
    raw = source.read_bytes()
    product = folder/"stellaris"
    image = product.read_bytes()
    result = verify(raw, image)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        result["frames"] = layout.native_frames(work/"frames", raw, image, result["layout"])
        result["faults"] = tangent_faults.audit(work, {"stock": source.resolve(), "bridge": product.resolve()})
    require(product.read_bytes() == image, "candidate changed")
    return result


def checked_build(source, folder):
    """Use only the original game binary as a build input. Never time or launch it."""
    bridge.build_from_stock(source.read_bytes(), folder)
    result = check_directory(source, folder)
    data = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(data)
    return result, data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--replay", action="store_true", help="recompute a previous proof and compare")
    cli.add_argument("--damage", action="store_true", help="also exercise six structural mutations in memory")
    args = cli.parse_args()
    folder = args.folder.resolve()
    if args.replay:
        result = check_directory(args.source, folder)
        report = (folder/"proof.json").read_bytes()
        require(json.loads(report) == json.loads(json.dumps(result)), "changed proof")
    else:
        result, report = checked_build(args.source, folder)
    print("H", result["candidate"], "proof", bench.digest(report))
    if args.damage:
        raw = args.source.read_bytes()
        print(layout.damage(raw, linear_image(raw), (folder/"stellaris").read_bytes()))
