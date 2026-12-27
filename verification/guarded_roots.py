"""Audit all positive, signed and exceptional paths of G."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, V24K, V24E, build, composed, guarded_roots as candidate, inplace
from . import blocks, bridge_layout as layout, bridge_roots as bridge, inplace_closure, piecewise_native
from . import guarded_layout as profile, guarded_seed as model
from . import mutation_refinement_roots as roots, piecewise_roots, split_paths, split_roots as shared
from .root_flow import LOOPS, require


def signed(x):
    return x-roots.WORD if x >= roots.SIGN else x


def decode(image, site, row, *, profile=profile):
    _, a, b, *_ = inplace.ROOTS[site]
    inline = list(layout.DIS.disasm(image[a:b], a))
    _, body = piecewise_roots.decode(image, site, None, row["start"], row["size"],
                                    expected=profile.specification(site))
    return inline, body


def check_signed(raw, image, details, *, profile=profile, sites=LOOPS):
    """Read actual states before JLE, both CMPs and each possible #DE."""
    values = sorted({v for v in shared.samples() if v >= roots.SIGN})
    result = {}
    for site in sites:
        reg, _, _, wide, *_ = LOOPS[site]
        row = details[site]
        inline, _ = decode(image, site, row, profile=profile)
        jle, = [i for i in inline if i.mnemonic == "jle"]
        hot, cold = jle.address+jle.size, row["positions"]["rounded"]
        old, new = roots.Run(raw, site), roots.Run(image, site, iteration_pc=wide+5)
        classes = Counter()
        examples = {}
        observations = []
        def record(vm, address, length, _):
            values = (vm.reg_read(blocks.REG[r]) for r in ("rax", "rdx", "rsi", "r10", "eflags"))
            observations.append((address-blocks.B, *values))
        for address in (wide+5, jle.address, hot, cold):
            new.vm.hook_add(uc.UC_HOOK_CODE, record, begin=blocks.B+address, end=blocks.B+address)
        for n in values:
            observations.clear()
            state = blocks.registers(Random(bench.SEED+n)) | {reg:n}
            require(old.run(state) == new.run(state) and old.faults == new.faults, "signed terminal", site, n)
            require(len(observations) == 3*new.iterations-2*int(bool(old.faults)), "event count")
            nonpositive = 0
            for index in range(0, len(observations), 3):
                pc, a, d, y, high, flags = observations[index]
                require((pc, a, d) == (wide+5, n, roots.MASK), "signed dividend")
                require(high == (state["r10"] if index == 0 or site == "root_a" else roots.ROOT_LIMIT),
                        "delayed R10", site, n)
                if signed(y) <= 0:
                    nonpositive += 1
                    require(index >= 3 and observations[index-1][0] == cold, "nonpositive hot retry")
                    v = n | y
                    status = ((v >> 31) & 1) | (int(((v >> 32) & 255).bit_count() % 2 == 0) << 2)
                    require(flags & 0xc5 == status, "nonpositive SHR status")
                if index+1 == len(observations):
                    require(old.faults == [0] and y == 0, "unexpected terminal divide")
                    continue
                branch, s, half, *_, status = observations[index+1]
                f = signed(s)//2
                expect = (s & 1) | (int(f == 0) << 6) | (int(f < 0) << 7)
                require(branch == jle.address and half == f & roots.MASK and status & 0x8c1 == expect,
                        "SAR flags", site, n)
                where, total, z, divisor, *_ = observations[index+2]
                require(where == (cold if f <= 0 else hot) and total == s and divisor == y
                        and signed(z) == (-(abs(signed(s))//2) if signed(s) < 0 else f),
                        "ADC or compare", site, n)
                key = ("positive" if f > 0 else "one" if s == 1 else "zero" if s == 0 else
                       "odd negative" if s & 1 else "even negative")
                classes[key] += 1
                examples.setdefault(key, dict(input=n, total=signed(s), next=signed(z)))
            require(nonpositive <= 1, "repeated nonpositive retry", site, n)
        require(set(classes) == {"positive", "one", "zero", "odd negative", "even negative"},
                "missing flag coverage", classes)
        result[site] = dict(inputs=len(values), sums=dict(classes), cases=examples)
    return result


def controls(raw, image, details, *, profile=profile):
    results = {}
    for site, (reg, *_) in LOOPS.items():
        row = details[site]
        positions = row["positions"]
        inline, body = decode(image, site, row, profile=profile)
        def pick(code, op, operands=None):
            inst, = [i for i in code if i.mnemonic == op and (operands is None or operands == i.op_str)]
            return inst
        tiny_body = inline
        if "direct_tiny" in row:
            address=row["direct_tiny"]
            tiny_body=list(layout.DIS.disasm(image[address:address+30],address))
        tiny = pick(tiny_body, "lea", f"eax, [{reg} + {reg}*2 + 0x18]")
        adc = pick(body, "adc")
        direct = "terminal" in positions
        low = pick(body, "mov", "eax, 0x344" if direct else "edx, 0x2d8")
        first = next(i for i in body if i.op_str == "rdx, cl")
        tail = pick(body, "or")
        tangent = pick(body, "imul", "rdx, rdx, 0xa7c5ac5")
        upper = pick(body, "lea", "edx, [rsi + 0x40000000]")
        witnesses = [
            ("tiny", 3, tiny.address+tiny.disp_offset, b"\x16"),
            ("polynomial", 8 if direct else 9, low.address+low.imm_offset,
             (828 if direct else 720).to_bytes(4, "little")),
            ("wide shift", 1 << 40, first.address, b"\x90"),
            ("cap", roots.ROOT_LIMIT**2, positions["cap"]+1, (model.split.P-1).to_bytes(4,"little")),
            ("top", 1 << 62, upper.address+upper.disp_offset, ((1 << 30)-1).to_bytes(4,"little")),
            ("tangent", 100000**2, tangent.address+tangent.imm_offset, (175921860).to_bytes(4,"little")),
            ("carry", roots.MASK-1, adc.address+adc.modrm_offset, bytes([adc.modrm ^ 0x10])),
            ("fault flags", roots.MASK-1, tail.address, bytes.fromhex("48 31 d2")),
        ]
        extra = []
        if "signed_retry" in row:
            # Here JG guards every reachable zero retry. JGE would trap
            # in the private block rather than the original IDIV.
            loop = row["signed_retry"]
            extra.append(("zero retry",roots.MASK,loop+20,b"\x7d",loop+8))
        else:
            witnesses.append(("zero retry", roots.MASK, pick(inline, "jle").address+1, b"\x8c"))
        old = roots.Run(raw, site)
        for label, n, address, wrong in witnesses:
            state = blocks.registers(Random(bench.SEED)) | {reg:n}
            guest = shared.Probe(image, site, row)
            guest.vm.mem_write(blocks.B+address, wrong)
            a, b = old.run(state), guest.run(state)
            changed = [k for k in a if a[k] != b[k]]
            require(changed, "unobserved change", label, site)
            if label in ("fault flags", "zero retry"):
                require(changed == ["eflags"] and old.faults == guest.faults == [0], "fault mismatch")
            results[site+"/"+label] = dict(input=n, changed=changed)
        for label, n, pc, wrong, target in [
                ("high half", 32 if direct else 8, pick(body, "xor").address, b"\x90\x90", row["narrow"]),
                ("sum width", 1 << 62, row["wide"]+3, b"\x90", row["wide"])]+extra:
            state = blocks.registers(Random(bench.SEED)) | {reg:n}
            guest = shared.Probe(image, site, row)
            guest.vm.mem_write(blocks.B+pc, wrong)
            prior = old.run(state)
            answer = bench.calculate(n,"stock")[0]
            require((old.faults==[0] and answer is None) if label=="zero retry" else
                    (not old.faults and prior["rsi"]==answer), "stock result")
            try:
                guest.run(state)
            except ValueError as exc:
                require(exc.args[0] == "unexpected exit" and guest.faults == [0] and
                        guest.vm.reg_read(blocks.REG["rip"]) == blocks.B+target, "wrong fault")
            else:
                raise ValueError("missing fault", site, label)
            results[site+"/"+label] = dict(input=n, spurious_fault=hex(target))
    return results


def verify(raw, image, *, full=False):
    require(build.digest(image) == candidate.EXPECTED, "different G image")
    shape = layout.shape(raw, bridge.linear_image(raw), image, full=full, profile=profile)
    edges = profile.edges(image, shape["roots"])
    values = shared.samples()
    if full:
        norm, history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq, _ in rows.values() for n in seq)
    vectors, counts = shared.compare(raw, image, shape["roots"], sorted(values), arithmetic=model, guarded=True)
    result = dict(original=ORIGINAL, base=V24K, linear=V24E, candidate=candidate.EXPECTED,
                  layout=shape, edges=edges, proof=model.proof(), registers=split_paths.verify(
                      raw, image, shape["roots"], guarded=True),
                  vectors=vectors, signed=check_signed(raw,image,shape["roots"]),
                  controls=controls(raw, image, shape["roots"]),
                  traces=shared.trace(raw, image, arithmetic=model))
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
        paths = {"stock": source.resolve(), "guarded": product.resolve()}
        result["faults"] = piecewise_native.contexts(work, paths, {"guarded": result["layout"]["roots"]})
    require(product.read_bytes() == image, "candidate changed")
    return result


def checked_build(source, folder):
    candidate.build_from_stock(source.read_bytes(), folder)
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
    print("G", result["candidate"], "proof", build.digest(report))
