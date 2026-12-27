"""In-place 2..7 and a shared nearest-power estimate with two divider widths."""
from argparse import ArgumentParser
from pathlib import Path

from . import bridge_roots, inplace, piecewise, split_roots


SITES = {name: (kind, start, inplace.ROOTS[name][2], hit, miss)
         for name, (kind, start, _, hit, miss) in bridge_roots.SITES.items()}
EXPECTED = "8e3f0d90e64914776086a0a0625fe5eda5994e71bad6167fe3fa8dbd8be8bccc"


def build_from_stock(raw, folder):
    return split_roots.build_from_stock(raw, folder, sites=SITES, source_name="inline_small_roots.S",
                                        expected=EXPECTED)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = parser.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
