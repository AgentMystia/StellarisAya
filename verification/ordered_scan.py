"""Build one private variant from the unchanged ordered v21b components."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch

from patcher import build, refined
from . import scan_refinement as scans


def make(raw, out, economy=8, capacity=8, align=4, resource=None):
    resource = economy if resource is None else resource
    if not {economy, capacity, resource} <= {4, 8, 16} or align not in (4, 5, 6):
        raise ValueError("unsupported group size")
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    original = build.PATCHES
    template = (original / "loops.S").read_text()
    overlay = (original / "ordered_scan.S").read_text()
    for old, new in (
        ('#include "year.S"', f'#include "{original}/year.S"'),
        ('#ifdef EXACT_CURSOR', overlay + '\n#ifdef EXACT_CURSOR'),
        ('    .p2align 4\n6:\n    .irp lane', '    .p2align .Lalign_\\site\n6:\n    .irp lane'),
        ('.irp lane,0,1,2,3,4,5,6,7', '.irp lane,' + ','.join(map(str, range(16)))),
        ('.irp lane,7,6,5,4,3,2,1', '.irp lane,' + ','.join(map(str, range(15, 0, -1))))):
        if template.count(old) != 1:
            raise ValueError("changed scalar template", old)
        template = template.replace(old, new)
    (out / "loops.S").write_text(template)
    sites, active, options = refined.selection(("scans", "roots", "release", "visibility", "length"))
    options.update({f"ECON_LANES={economy}", f"CAP_LANES={capacity}", f"ECON_ALIGN={align}",
                    f"RESOURCE_LANES={resource}"})
    if build.digest(raw) != build.SHA:
        raise ValueError("need original Build 27144646")
    with patch.object(build, "PATCHES", out.resolve()):
        build._emit(out, raw, sites, active, options, 8192)
    report = scans.verify(raw, (out / "stellaris").read_bytes(), require_arbitrary=True)
    for name, item in report["sites"].items():
        kind = build.PRECISE_SCANS[name][0]
        if kind in ("economy", "capacity"):
            expected = capacity if kind == "capacity" else resource if name == "econ_resource" else economy
            scans.require(item["lanes"] == expected, "wrong unroll", name, item["lanes"])
    (out / "scans.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["candidate"], report["programs"], report["unsat"], report["sat"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--economy", type=int, default=8)
    parser.add_argument("--capacity", type=int, default=8)
    parser.add_argument("--align", type=int, default=4)
    parser.add_argument("--resource", type=int)
    args = parser.parse_args()
    make(args.stock.read_bytes(), args.out, args.economy, args.capacity, args.align, args.resource)
