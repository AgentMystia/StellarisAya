"""Assemble G's original A/B and only J's C at the same addresses."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import guarded_roots, piecewise, root_dispatch, root_placement, split_roots

EXPECTED = "4ba6aa248feeee2227501c5f386a985088b8ab2a16062fda94b2df41c071c3ac"
SITES = guarded_roots.SITES | {"root_c": root_dispatch.SITES["root_c"]}


def source():
    g = root_placement.source("base")
    j = root_dispatch.source()
    stem = ".macro guarded "
    entry = "guarded root_c, rcx, ecx, r10d\n"
    if not g.endswith(entry) or not j.endswith(entry) or j.count(stem) != 1:
        raise ValueError("G/J source changed")
    # Expand both original G invocations. Redefine the macro from J for C.
    return g.removesuffix(entry)+".purgem guarded\n"+j[j.index(stem):j.index(".endm\n")+6]+entry


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script = Path(tmp).resolve()/"dispatch_c.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
