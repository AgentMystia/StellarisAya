"""G keeps positive retries local and computes 2..7 without a divide."""
from argparse import ArgumentParser
from pathlib import Path

from . import inline_small_roots, piecewise, split_roots


SITES = inline_small_roots.SITES | {"root_a":split_roots.SITES["root_a"]}
EXPECTED = "12529794b92383938b6cc7673484176a78481c3e6a4c8a73b9db057c358b7a7a"


def build_from_stock(raw, folder):
    return split_roots.build_from_stock(raw, folder, sites=SITES, source_name="guarded_roots.S",
                                        expected=EXPECTED)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = parser.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
