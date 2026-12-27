"""Correct First's original tangent when the error is provably at least one."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import piecewise, signed_all, split_roots
from verification.root_flow import require
from . import band_adjust as arithmetic, band_first as first


EXPECTED = "8c394b2703a722c6e98bcd6c178e6550ddf9099160e2a585c1e932b4d9975e95"


def source():
    old = first.source()
    before = r""".Ltangent_\site:
    imul rsi,rdx,175921861
    shr rsi,45
    add esi,50000
    mov edx,2
    mov eax,\low
    div esi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
"""
    after = r""".Ltangent_\site:
    mov edx,esi
    imul rsi,\n,175921861
    shr rsi,45
    cmp \low,1499866112
    adc esi,49999
    mov eax,\low
    div esi
    add eax,esi
    mov edx,eax
    shr edx,1
"""
    require(old.count(before) == 2 and arithmetic.THRESHOLD - arithmetic.START == 1499866112,
            "different hot estimator")
    return old.replace(before, after)


def build_from_stock(raw, folder):
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "adjusted.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=signed_all.SITES, source_name=path,
                                            expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
