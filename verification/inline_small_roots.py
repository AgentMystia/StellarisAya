"""Audit F with the old dead-tail checks and the two JNS flag producers."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, V24K, V24E, build, composed, inline_small_roots as candidate, inplace
from . import blocks, bridge_layout as layout, bridge_roots as bridge, inplace_closure, piecewise_native
from . import inline_small_layout as profile, inline_small_seed as model
from . import mutation_refinement_roots as roots, split_paths, split_roots as shared
from .root_flow import LOOPS, require


def small_and_signed(raw, image):
    """Track the exact value consumed by JNS and R10 at every signed cut."""
    result = {}
    for site, (reg, _, _, wide, *_) in LOOPS.items():
        code = list(layout.DIS.disasm(image[inplace.ROOTS[site][1]:inplace.ROOTS[site][2]],
                                      inplace.ROOTS[site][1]))
        sign, = (i for i in code if i.mnemonic == "jns")
        tail = inplace.ROOTS[site][2]-7
        events = []
        old = roots.Run(raw, site)
        runner = roots.Run(image, site, iteration_pc=wide+5)
        def read(vm, name):
            return vm.reg_read(blocks.REG[name])
        def observe(vm, pc, size, _):
            address = pc-blocks.B
            if address == wide+5:
                events.append(("idiv", read(vm,"r10"), read(vm,"rsi")))
            elif address == wide+8:
                events.append(("add", (read(vm,"rax")+read(vm,"rsi")) & roots.MASK))
            elif address == tail and site != "root_a":
                events.append(("shr", (read(vm,"rax") & 0xffffffff) >> 2))
            elif address == sign.address:
                events.append(("jns", read(vm,"rax"), read(vm,"rdx"), (read(vm,"eflags") >> 7) & 1))
        runner.vm.hook_add(uc.UC_HOOK_CODE, observe)
        signs = set()
        observed = {}
        for n in [*range(8), roots.SIGN, roots.SIGN+1, roots.MASK-1, roots.MASK]:
            events.clear()
            state = blocks.registers(Random(bench.SEED+n)) | {reg:n}
            require(old.run(state) == runner.run(state), "exit", site, n)
            divs = 0
            expected = None
            for name, *values in events:
                if name == "idiv":
                    delayed = n >= roots.SIGN and not divs
                    r10 = state["r10"] if delayed or site == "root_a" else roots.ROOT_LIMIT
                    require(values[0] == r10 and (divs or values[1] == model.seed(n)),
                            "R10 or signed divisor", site, n, divs)
                    divs += 1
                elif name == "jns":
                    require(values == [expected, expected, expected >> 63], "incorrect sum or SF", site, n)
                    signs.add(values[2])
                    expected = None
                else:
                    require(expected is None and (name != "shr" or 2 <= n < 8), "wrong SF producer")
                    expected, = values
            require(expected is None and divs == model.divisions(site,n)[1], "signed count", site, n)
            observed[str(n)] = dict(divisions=divs, events=len(events), fault=bool(runner.faults))
        require(signs == {0, 1}, "missing signed polarity")
        mutations = {}
        if site != "root_a":
            for name, n, pc, wrong in (("first R10", 6, wide+11, b"\x90"*6),
                                       ("JNS polarity", 2, sign.address, b"\x78")):
                state = blocks.registers(Random(bench.SEED)) | {reg:n}
                altered = roots.Run(image, site, iteration_pc=wide+5)
                altered.vm.mem_write(blocks.B+pc, wrong)
                a, b = old.run(state), altered.run(state)
                changed = [k for k in a if a[k] != b[k]]
                require(changed and (name != "first R10" or changed == ["r10"]),
                        "undetected inline mutation", site, name)
                mutations[name] = changed
        result[site] = dict(observed=observed, mutations=mutations)
    return result


def verify(raw, image, *, full=False):
    require(build.digest(image) == candidate.EXPECTED, "different F image")
    shape = layout.shape(raw, bridge.linear_image(raw), image, full=full, profile=profile)
    values = shared.samples()
    if full:
        norm, history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq, _ in rows.values() for n in seq)
    vectors, counts = shared.compare(raw, image, shape["roots"], sorted(values), arithmetic=model)
    result = dict(original=ORIGINAL, base=V24K, linear=V24E, candidate=candidate.EXPECTED,
                  layout=shape, proof=model.proof(), registers=split_paths.verify(
                      raw, image, shape["roots"], uniform=True),
                  vectors=vectors, small=small_and_signed(raw,image),
                  controls=shared.controls(raw, image, shape["roots"], profile=profile),
                  traces=shared.trace(raw, image, arithmetic=model))
    if full:
        sites = composed.sites("v24e") | {"tail": ("tail", build.RX_END, build.CODE+shape["size"], 0, 0)}
        result.update(history=history, cases=bench.table(rows, counts)[1], kernel=bridge.kernel(raw, image),
                      predecessors=profile.history(raw, image), references=inplace_closure.data_references(image, sites))
    return result


def check_directory(source, folder):
    product = folder/"stellaris"
    raw, image = source.read_bytes(), product.read_bytes()
    result = verify(raw, image, full=True)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        result["frames"] = layout.native_frames(work/"frames", raw, image, result["layout"])
        paths = {"stock": source.resolve(), "inline": product.resolve()}
        result["faults"] = piecewise_native.contexts(work, paths, {"inline": result["layout"]["roots"]})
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
    print("F", result["candidate"], "proof", build.digest(report))
