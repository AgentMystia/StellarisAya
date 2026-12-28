"""Build the four roots and the shared Wave helper from the original 27144646 ELF."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ORIGINAL, angle_product, build, inplace
from .page_roots import require
from .release import PRODUCT, VERSION


FOURTH = {
    "root_d": ("local", 0x1c2b9fa, 0x1c2ba44, 0x1c2ba9b, 0x1c2ba9b),
    "root_d_seed": ("local", 0x1c2ba56, 0x1c2ba60, 0x1c2ba10, 0x1c2ba10),
}
SOURCE = Path(__file__).with_suffix(".S").resolve()
ROOTS = {"roots": (SOURCE, inplace.ROOTS | FOURTH)}


def assemble(raw, work):
    from benchmarks import trig_wave

    require(__debug__ and build.digest(raw) == ORIGINAL, "expected Linux 27144646")
    parts = inplace.compile_blocks(work, ("roots",), definitions=ROOTS)
    # Build the same Wave source measured in isolation. A second copy would
    # need its own proof of identity against the reviewed instruction bytes.
    wave = trig_wave.assemble(work)
    a, b = angle_product.START, angle_product.STOP
    require(build.digest(raw[a:b]) == angle_product.ORIGIN and
            build.digest(wave) == angle_product.WAVE and len(wave) == b-a, "Wave identity")
    parts["wave"] = a, wave
    return inplace.replace(raw, parts)


def build_from_stock(raw, folder):
    folder = Path(folder).resolve()
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not folder.exists(), "choose a new local output directory")
    with TemporaryDirectory(dir=folder.parent) as work:
        image, regions = assemble(raw, Path(work))
    require(build.digest(image) == PRODUCT, "different linked image")
    report = dict(version=VERSION, original=ORIGINAL, sha256=build.digest(image), regions=regions,
                  changed=sum(a != b for r in regions
                              for a,b in zip(raw[r["start"]:r["end"]],
                                             image[r["start"]:r["end"]], strict=True)))
    folder.mkdir(mode=0o700)
    with (folder / "stellaris").open("xb") as f:
        f.write(image)
    require((folder / "stellaris").read_bytes() == image, "write failed")
    (folder / "stellaris").chmod(0o500)
    with (folder / "manifest.json").open("x") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")
    return image


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("stock", type=Path)
    p.add_argument("folder", type=Path)
    args = p.parse_args()
    print(VERSION, build.digest(build_from_stock(args.stock.read_bytes(), args.folder)))
