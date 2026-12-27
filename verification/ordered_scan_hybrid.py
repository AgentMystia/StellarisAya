"""Check the two read-free entry arms of the experimental hybrid.

Use the ordinary arbitrary-cursor proof for each projection. Check all
branch destinations and both fallthroughs removed by the projection.
"""
import io
from pathlib import Path
import json
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import build, refined
from . import scan_refinement as scans
from .scan_refinement import require


WIDE = dict(econ_category=8, cap_fc=16, cap_de=16, cap_dd=16, cap_179=16)


def project(program, lanes, step):
    """Split after TEST p,p / JNE tail / CMP l,B / JB small.

    Small arm: fall through from JNE to the four-way preheader instead
    of comparing the limit twice. The latter CMP overwrites the flags.
    Large arm: redirect the impossible JB (end < B) to the scalar tail.
    The two projections agree with their original arms on their domains.
    """
    tail, small = program[1][1], program[3][1]
    require(4 < small < tail and program[:4] == (
        ("test",), ("jne", tail), ("cmp", "l", lanes * step), ("jb", small)),
        "group dispatch")
    require(program[small-1] == ("jmp", "hit") and program[small] == ("cmp", "l", 4*step),
            "group fallthrough")
    require(program[tail:tail+6] == (("read", 0), ("je", "hit"), ("add", "p", step),
                                  ("cmp", "l", "p"), ("jne", tail), ("jmp", "miss")),
            "shared scalar suffix")
    require(all(i[1] >= 4 for i in program[4:] if i[0].startswith("j") and isinstance(i[1], int)),
            "dispatch reentry")

    def subset(indices, expected):
        labels = {old: i for i, old in enumerate(indices)}
        code = []
        for old in indices:
            instruction = program[old]
            if instruction[0].startswith("j") and isinstance(instruction[1], int):
                dest = tail if old == 3 else instruction[1]
                require(dest in labels, "cross-arm edge", old, dest)
                instruction = instruction[0], labels[dest]
            code.append(instruction)
        require(sum(i[0] == "read" for i in code) == expected + 1, "wrong lane count")
        return tuple(code)

    return (subset([0, 1, *range(small, len(program))], 4),
            subset([*range(small), *range(tail, tail + 6)], lanes))


def verify(stock, data, *, full=False):
    require(build.digest(stock) == build.SHA, "original digest")
    elf = ELFFile(io.BytesIO(data))
    frames = scans.extensions(elf)
    programs = {}
    report, specs = {}, {}
    for name, (_, pc, cut, hit, miss) in build.PRECISE_SCANS.items():
        old = list(scans.DIS.disasm(stock[pc:pc + 40], pc, count=5))
        spec = specs[name] = scans.inputs(old)
        redirect = scans.instructions(data, pc, cut)
        require(redirect[0].mnemonic == "jmp" and all(i.mnemonic == "nop" for i in redirect[1:]),
                "redirect", name)
        root = scans.immediate(redirect[0])
        frame = frames[root]
        stop = root + frame["address_range"]
        require(frame["initial_location"] == root and scans.covered(elf, root, stop), "mapping", name)
        program = scans.decode(scans.instructions(data, root, stop), spec, hit, miss)
        if name in WIDE:
            paths = project(program, WIDE[name], spec.step)
        else:
            paths = (program,)
        report[name] = dict(body=hex(root), lanes=sum(i[0] == "read" for i in paths[-1]) - 1,
                            arbitrary_cursor=True)
        for path in paths:
            require(path[0] == ("test",), "missing guard", name)
            key = spec.width, spec.scale, path
            if key not in programs:
                programs[key] = scans.prove(path, spec, arbitrary=True)
    result = dict(original=build.SHA, candidate=build.digest(data), sites=report,
                  programs=len(programs), unsat=sum(programs.values()), large=WIDE,
                  arbitrary_cursor=sorted(report), scope=__doc__.strip())
    if full:
        result["boundaries"] = scans.boundary_runs(stock, data, specs, report)
    return result


def make(stock, out, *, full=False):
    require(build.digest(stock) == build.SHA, "original digest")
    original = build.PATCHES
    template = (original / "loops.S").read_text()
    anchor = "    cmp \\end, .Llanes_\\site*\\step"
    require(template.count(anchor) == 1, "changed preheader")
    template = template.replace('#include "year.S"', f'#include "{original}/year.S"')
    template = template.replace(anchor, (original / "ordered_scan_hybrid.S").read_text() + anchor)
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    (out / "loops.S").write_text(template)
    sites, active, options = refined.selection(("scans", "roots", "release", "visibility", "length"))
    with patch.object(build, "PATCHES", out.resolve()):
        build._emit(out, stock, sites, active, options | {"hybrid_groups"}, 8192)
    result = verify(stock, (out / "stellaris").read_bytes(), full=full)
    (out / "hybrid.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result["candidate"], result["programs"], result["unsat"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--full", action="store_true", help="run additional isolated boundary vectors")
    args = parser.parse_args()
    make(args.stock.read_bytes(), args.out, full=args.full)
