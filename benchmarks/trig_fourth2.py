"""Independent adapter for D2 and D2+Wave, reusing the existing full Motion capture."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from verification import blocks
from verification.register_machine import DIS
from verification.root_flow import END, START, require, take
from . import motion_parent as native, trig_fourth as d, trig_fourth2_trace as trace
from . import trig_fourth_native as first, trig_wave as w


SOURCE = d.angles.common.BUILD/"aya-equivalence/dc-better/stellaris"
IDENTITY = "7789e27c157470a8105376812e6624a1718de6f524becd0d62edcc00e0e013b7"
IDS = {name: d.compat.EXPECTED[name] for name in ("stock", "v25ra")} | dict(v27dc=IDENTITY)
PROOF = d.PROOF.with_name("trig_fourth2_proof.json")


def sources(path):
    return {name: d.compat.SOURCES[name] for name in ("stock", "v25ra")} | dict(v27dc=path)


def images(path):
    data = {name: file.read_bytes() for name, file in sources(path).items()}
    require({k: native.sha(x) for k, x in data.items()} == IDS, "different D2 image")
    second, ra = data["v27dc"], data["v25ra"]
    require(ra[START:trace.CUT] == second[START:trace.CUT] and ra[d.LIMIT:END] == second[d.LIMIT:END] and
            take(DIS, second, trace.CUT, "mov rsi, rdi", "shr rsi, 1", f"jno {d.HELPER:#x}") == d.LIMIT,
            "changed D2 cut or suffix")
    require(all(ra[a:a+n] == second[a:a+n] for a, n in first.additions("R").items()), "changed Ra blocks")
    require(take(DIS, second, trace.DIV32, "div esi") == trace.DIV32+2 and
            take(DIS, second, trace.DIV64, "div rsi") == trace.DIV64+3 and
            take(DIS, second, trace.STOP-5, f"jmp {d.END_D:#x}") == trace.STOP, "different D2 divide or exit")
    for name, a, b, _ in native.SECTIONS:
        if name != "m_body":
            require(data["stock"][a:b] == ra[a:b] == second[a:b], "changed supporting code", name)
    return data


def fixtures(folder, path, block, capture=False):
    """O, R, D2 and D2+Wave. Modify the isolated fixture only."""
    require(native.sha(block) == d.compat.proof.BLOCK, "Wave digest")
    rows = {}
    for role, name in trace.IMAGES.items():
        program = folder/role/"motion"
        if role == "W":
            program.parent.mkdir(mode=0o700)
            w.update_fixture(folder/"D/motion", program, block)
        else:
            extra = first.additions("O" if role == "O" else "R")
            if role == "D":
                extra[d.HELPER] = trace.STOP-d.HELPER
            checked = native.compile_fixture(program.parent, sources(path)[name], extra)
            require(checked["image_sha256"] == IDS[name], "different D2 control", role)
        raw = program.read_bytes()
        elf = ELFFile(BytesIO(raw))
        at = native.offset(elf, w.START, w.STOP, 5)
        digest = native.sha(raw[at:at+w.STOP-w.START])
        require(digest == (d.compat.proof.BLOCK if role == "W" else d.compat.PRIOR), "different Wave scope")
        rows[role] = dict(program=native.sha(raw), runner=native.sha(elf.get_section_by_name(".text").data()))
        if capture:
            rows[role]["staged"] = first.provider(program)
    require(len({r["runner"] for r in rows.values()}) == 1, "different caller")
    return rows


def captures(folder, path, block, inputs, pairs, previous):
    with patch.object(native, "NATIVE", first.DRIVER), patch.object(
            native, "checked_call", return_value=[f'.include "{first.ASM}"']):
        programs = fixtures(folder, path, block, capture=True)
    require(all(programs[k] == previous["programs"][k] for k in ("O", "R")), "changed capture controls")
    for label, items in inputs.items():
        report, result = first.check_capture(folder, [(item, ()) for item in items])
        require(report == previous["ordinary"][label], "changed native return", label)
        if label == "special_d":
            same = [(item, (d.routes.normalize_d(item["input"]["coeff"][3]),)*2) for item in items]
            control, _ = first.check_capture(folder, same, True, result)
            require(control == previous["identical_pair_control"], "changed pair control")
    for label, items in pairs.items():
        got, _ = first.check_capture(folder, items, True)
        require(got == previous["staged"][label], "different staged native calls", label)
    return dict(programs=programs, ordinary=sum(map(len, inputs.values())), staged=sum(map(len, pairs.values())),
                identical=len(inputs["special_d"]), stride=first.STRIDE)


def controls(image, block, original, anchor, edges):
    upper = edges["high"]["above"]
    tests = (
        ("unsigned_upper", 0x3829ad9, 0x72, 0x76, (upper["x"], upper["y"]), "D divider branch"),
        ("wrong_sign", 0x1c2ba0b, 0x81, 0x80, d.ROUNDING[2], "unreachable signed division"),
        ("flag_only", 0x3829b2f, 0xf2, 0xd2, d.ROUNDING[-1], "different D terminal"),
        ("wrong_width", 0x3829aa7, 0x75, 0x74, (1, 1-d.math.QUARTER),
         "unexpected dividend, divisor, width or PC"),
    )
    result = {}
    for name, at, prior, after, pair, reason in tests:
        require(image[at] == prior, "different D2 control", name)
        engine = trace.D2(image, "W", block)
        engine.vm.mem_write(blocks.B+at, bytes([after]))
        n = d.math.pair(*pair)
        try:
            engine.execute(anchor, "d", pair)
            if name == "wrong_width":
                original.execute(anchor, "d", pair)
                trace.check_division(original.d_history[0], engine.d_history[0], n, n//2, {})
        except ValueError as error:
            require(error.args[0] == reason, "wrong counterexample", name, error)
            if name == "flag_only":
                require(error.args[1:] == (n, ["eflags"]), "wrong flag witness")
            result[name] = dict(n=n, inputs=pair, pc=hex(at), rejection=reason)
        else:
            raise ValueError("missed negative control", name)
    return result


def verify(folder, path):
    data = images(path)
    evidence = json.loads(d.PROOF.read_bytes())
    block = w.assemble(folder)
    require(native.sha(block) == evidence["block"] == d.compat.proof.BLOCK and
            native.sha_file(first.ASM) == evidence["native"]["assembly"] and
            native.sha_file(first.DRIVER) == evidence["native"]["source"] and
            native.sha_file(native.NATIVE) == evidence["driver"], "different proof sources")
    image = data["v27dc"]
    context = json.loads(d.compat.PROOF.read_bytes())["results"]["v27d"]
    elf = ELFFile(BytesIO(image))
    projection = d.compat.proof.projection(image, block)
    callers = d.compat.callers(image, elf)
    unwind = d.compat.unwind_checks(folder/"frames", elf, image)
    require(callers == context["callers"] and unwind == context["unwind"], "D2 Wave caller or FDE")
    inputs, staged = d.ordinary(data["stock"])
    require(d.attainable() == evidence["edges"], "changed angular domain")
    original = trace.old.Complete(data["stock"], "O", block)
    negative = controls(image, block, original, inputs["legacy"][0], evidence["edges"])
    stats, pairs = trace.verify(data, block, inputs, staged, evidence)
    observed = captures(folder/"states", path, block, inputs, pairs, evidence["native"])
    programs = fixtures(folder/"regular", path, block)
    ordinary = native.corpus(inputs, 1)
    require(native.sha(ordinary.payload) == evidence["payload"] and native.sha(ordinary.outputs) == evidence["outputs"]
            and all(programs[k] == evidence["programs"][k] for k in ("O", "R")), "changed calls or controls")
    for role in d.ROLES:
        result = native.run_one(folder/"regular"/role/"motion", ordinary)
        require(all(r["ns"] == 0 and r["calls"] == len(inputs[k]) for k, r in result.items()), "regular fixture")
    return dict(images=IDS, previous=native.sha_file(d.PROOF), wave=native.sha(block), programs=programs,
                native=observed, projection=projection, callers=callers, unwind=unwind, groups=stats, negative=negative,
                division_pcs=[hex(x) for x in (trace.OLD32, trace.OLD64, trace.DIV32, trace.DIV64)])


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--image", type=Path, default=SOURCE)
    cli.add_argument("--receipt", type=Path)
    args = cli.parse_args()
    output = args.folder.resolve()
    output.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=output) as scratch:
        result = verify(Path(scratch), args.image)
    encoded = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different D2 return checks")
    else:
        with (output/"proof.json").open("xb") as f:
            f.write(encoded)
    print(result["images"], result["groups"]["independent_d"])
