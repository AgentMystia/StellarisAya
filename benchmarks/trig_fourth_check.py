"""Check original, compact Ra, D and a D+Wave fixture on full Motion calls."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from verification import blocks
from verification.root_flow import require
from . import motion_parent as native, trig_fourth as d
from . import trig_fourth_native as hardware, trig_fourth_trace as trace


def controls(img, block, item, evidence):
    """Damage one local D instruction at a time. Require a precise rejection."""
    upper = evidence["high"]["above"]
    tests = (
        ("strict_stop", 0x3829ab4, 0x83, 0x87, (upper["x"], upper["y"]), "D divider branch"),
        ("lost_round", 0x3829ad9, 0xd8, 0xe8, d.ROUNDING[0], "different D terminal"),
        ("wrong_flags_only", 0x3829aed, 0xf2, 0xd2, d.ROUNDING[-1], "different D terminal"),
        ("wrong_output_register", 0x3829ae8, 0xc2, 0xc1, d.ROUNDING[1], "different D terminal"),
    )
    result = {}
    for name, addr, before, after, values, reason in tests:
        require(img[addr] == before, "unknown D operand", name)
        fixture = trace.Complete(img, "W", block)
        fixture.vm.mem_write(blocks.B+addr, bytes([after]))
        try:
            fixture.execute(item, "d", values)
        except ValueError as error:
            require(error.args[:2] == (reason, d.math.pair(*values)), "unexpected rejection", name, error)
            changes = error.args[2] if len(error.args)>2 else []
            if name == "wrong_flags_only":
                require(changes == ["eflags"], "missing flag-only witness")
            result[name] = dict(at=hex(addr), pair=values, n=error.args[1], reason=reason, changed=changes)
        else:
            raise ValueError("missed D negative control", name)
    return result


def verify(folder, fourth):
    images = d.compat.images(fourth)
    baseline = json.loads(d.compat.PROOF.read_bytes())
    block = d.compat.w.assemble(folder)
    require(baseline["images"] == d.compat.EXPECTED and baseline["prior"] == d.compat.PRIOR and
            baseline["block"] == native.sha(block) == d.compat.proof.BLOCK and
            baseline["previous"] == native.sha_file(d.compat.previous.PROOF), "Wave association")
    layout = hardware.check_input(images)
    original = images["stock"]
    inputs, staged = d.ordinary(original)
    domains = d.attainable()
    rejection = controls(images["v27d"], block, inputs["legacy"][0], domains)
    results, pairs = trace.verify(images, block, inputs, staged, domains)
    observer = hardware.native_observations(folder/"state", fourth, block, inputs, pairs)
    programs = hardware.fixtures(folder/"regular", fourth, block)
    old = json.loads(d.compat.previous.PROOF.read_bytes())["fixtures"]
    ordinary = native.corpus(inputs, 1)
    for role in d.ROLES:
        if role in ("O", "R"):
            require(programs[role]["program"] == old[d.IMAGES[role]]["original"]["binary_sha256"],
                    "different baseline executable")
        info = native.run_one(folder/"regular"/role/"motion", ordinary)
        require(all(row["ns"] == 0 and row["calls"] == len(inputs[k]) for k, row in info.items()),
                "native call count")
    return dict(images=d.compat.EXPECTED, layout=layout, block=native.sha(block),
                compatibility=native.sha_file(d.compat.PROOF), previous=native.sha_file(d.five.PROOF),
                arithmetic=native.sha_file(d.angles.MATH), edges=domains, negative=rejection,
                groups=results, native=observer, programs=programs, driver=native.sha_file(native.NATIVE),
                payload=native.sha(ordinary.payload), outputs=native.sha(ordinary.outputs))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--fourth", type=Path, default=d.compat.PILOT)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    root = args.folder.resolve()
    root.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=root) as directory:
        result = verify(Path(directory), args.fourth)
    encoded = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different four-way observation")
    else:
        with (root/"proof.json").open("xb") as out:
            out.write(encoded)
    for k, row in result["groups"].items():
        print(k, row["calls"], dict(row["visits"]), dict(row["d_ops"]))
