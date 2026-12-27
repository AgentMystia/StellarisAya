"""Independent division-free candidate for high word two, preserving all other paths."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import band_roots, piecewise, signed_all, split_roots
from verification.root_flow import LOOPS, require
from . import band_polynomial as estimate


EXPECTED = "8921994790b7d428392547e1701359c976aa178102ced27f6f126638a93ff2cd"


def helper(site):
    sequence = estimate.instructions(estimate.choose(), "edi" if site == "root_a" else "ecx")
    code = [s for s, _, _ in sequence["quartic"]]
    require(len(code) == 26 and code[3] == "jmp polynomial" and code[14] == "mov edx,esi",
            "unexpected certificate instructions")
    anchor = f".Lpoly_{site}:"
    tail = code[4:-1] + [f"jmp .Lcached_{site}+{12 if site == 'root_a' else 13}"]
    return "    .balign 32,0x90\n" + anchor + "\n" + "".join(f"    {s}\n" for s in tail)


def source():
    anchor = "    .long .Lcold_root_c-.-4\n"
    code = [s for s, _, _ in estimate.instructions(estimate.choose())["quartic"]]
    front = "".join(f"    {line}\n" for line in code[:3])
    helpers = "".join(helper(site) for site in LOOPS)
    text = signed_all.source()
    old = (r".Ltangent_\site:" + "\n    imul rdx,rdx,175921861\n    shr rdx,45\n"
           "    add edx,50000\n")
    replacement = (r".Ltangent_\site:" + "\n" + front +
                   "    .byte 0xe9\n" + r"    .long .Lpoly_\site-.-4" + "\n    .byte 0x66,0x90\n")
    require(text.count(old) == 2 and text.count(anchor) == 1, "changed direct source")
    return text.replace(old, replacement).replace(anchor, anchor + helpers)


def build_from_stock(raw, folder):
    estimate.proof()
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "quartic_direct.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=band_roots.SITES,
                                             source_name=path, expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    options = cli.parse_args()
    build_from_stock(options.stock.read_bytes(), options.folder.resolve())
