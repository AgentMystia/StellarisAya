"""Independent integer-root experiments appended after the v23s fast code."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import ORIGINAL, V23S, build, composed, inplace, refined


MODES = {
    "seed": (),
    "divide": ("piecewise_div32",),
    "near": ("piecewise_div32", "piecewise_nearest"),
}
SOURCE = Path(__file__).resolve().parents[2]
STOCK = SOURCE.parent/"bootstrap/stellaris"
BASE = SOURCE/"build/static-recompile/candidates/v23s/stellaris"
STATIC = {k: v for k, v in composed.sites("v23s").items() if k not in inplace.ROOTS}


def selection(mode):
    sites, active, options = refined.selection(composed.BASE_GROUPS+("roots",))
    if mode != "seed":
        for key, (_, _, _, done, _) in inplace.ROOTS.items():
            group, a, b, resume, _ = sites[key]
            sites[key] = group, a, b, resume, done
    return sites, active, options | set(MODES[mode])


def make(raw, base, folder, mode):
    if build.digest(raw) != ORIGINAL or build.digest(base) != V23S:
        raise ValueError("expected Linux 27144646 and v23s")
    sites, active, options = selection(mode)
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp)
        # Keep the old release, visibility and scan code first. Suppress
        # only the v21b root macros inside year.S. The new source uses
        # the generated root frame directives and linker symbols.
        source = build.PATCHES.resolve()
        (work/"loops.S").write_text(
            f'#undef ROOTS\n#include "{source}/loops.S"\n#include "{source}/piecewise_roots.S"\n')
        with patch.object(build, "PATCHES", work):
            build._emit(work, raw, sites, active, options, 8192)
        parent = (work/"stellaris").read_bytes()
        layout = json.loads((work/"manifest.json").read_bytes())
    fixed = {}
    for name, (_, a, b, _, _) in STATIC.items():
        if parent[a:b] != raw[a:b] or raw[a:b] == base[a:b]:
            raise ValueError("overlap or unexpected baseline", name)
        fixed[name] = (a, base[a:b])
    image, regions = inplace.replace(parent, fixed)
    record = dict(mode=mode, original=ORIGINAL, base=V23S, sha256=build.digest(image),
                  fixed=regions, parent_layout=layout)
    path = folder/"stellaris"
    with path.open("xb") as stream:
        stream.write(image)
    path.chmod(0o500)
    with (folder/"manifest.json").open("x") as stream:
        stream.write(json.dumps(record, indent=1, sort_keys=True)+"\n")
    print(mode, record["sha256"], "fast section", layout["fast"]["size"], "bytes")
    return image, record


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("folder", type=Path, help="new private directory")
    parser.add_argument("--stock", type=Path, default=STOCK)
    parser.add_argument("--base", type=Path, default=BASE)
    args = parser.parse_args()
    make(args.stock.read_bytes(), args.base.read_bytes(), args.folder.resolve(), args.mode)
