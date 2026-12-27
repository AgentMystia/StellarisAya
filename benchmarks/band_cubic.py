"""Separate A-only cold experiment. Preserve Ra's entire H=2 hot sequence."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import piecewise, signed_all, split_roots
from verification.root_flow import require
from . import band_cubic_math as math


EXPECTED = "20869875e6e7a7d55b0df44a07e0092a3f11230ecf0dc2e3a9257de679a46b0a"


def source():
    original = signed_all.source()
    old = r""".Llinear_\site:
    shr rdx,18
    add edx,65536
    jmp .Lmiddle_\site
"""
    changed = r""".Llinear_\site:
    shr rdx,18
.ifc \site,root_a
    mov ebx,esi
    .byte 0xe9
    .long .Lcubic_a-.-4
    nop
.else
    add edx,65536
    jmp .Lmiddle_\site
.endif
"""
    addition = r"""    .balign 32,0x90
.Lcubic_a:
    lea eax,[rdx-65536]
    mov esi,196096
    sub esi,edx
    imul eax,eax
    imul rax,rsi
    shr rax,35
    sub edx,eax
    add edx,65536
.Lcubic_loop:
    mov rsi,rdx
    mov edx,ebx
    mov eax,edi
    div esi
    finish root_a, .Lcubic_loop, 1
"""
    anchor = "    .long .Lcold_root_c-.-4\n"
    require(original.count(old) == 2 and original.count(anchor) == 1 and
            math.P + math.P//2 - math.SLACK == 196096, "different Ra linear source")
    # Only the first expansion contains A and B. C remains unchanged.
    return original.replace(old, changed, 1).replace(anchor, anchor + addition)


def build_from_stock(raw, folder):
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "cubic.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=signed_all.SITES, source_name=path,
                                            expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
