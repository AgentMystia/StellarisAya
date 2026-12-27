"""Invert the B/C positive dispatch without changing G's helper addresses."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import guarded_roots, piecewise, root_placement, split_roots


EXPECTED = "b27a2e298079cf4b703d75e500b2e54c02bf7a2489b339c14097bd89741460e5"
SITES = {name:(kind,a-(0 if name=="root_a" else 2),b,yes,no)
         for name,(kind,a,b,yes,no) in guarded_roots.SITES.items()}


def source():
    text = root_placement.source("base")
    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError("different G source",old)
        text = text.replace(old,new)
    replace(r"""    cmp rcx,8
    jae lookup_\site
    lea eax,[rcx+rcx*2+24]
    jmp .Ltiny_\site""",
            r"""    cmp rcx,8
    jl .Lother_sign_\site
    jmp lookup_\site
.Lother_sign_\site:
    /* Same CMP. For a signed value < 8, CF=0 means bit 63 is set. */
    jae .Lsigned_\site
    jmp .Ltiny_\site
    .fill 3,1,0x90""")
    replace(r".Lgate_\site+0x179",r".Lgate_\site+0x17b")
    replace(r".Lgate_\site+0x54",r".Lgate_\site+0x56")
    replace(".Ltiny_\\site:\n", r""".Ltiny_\site:
.ifnc \site,root_a
    lea eax,[rcx+rcx*2+24]
.endif
""")
    replace("    .fill 4,1,0x90\n","")
    return text


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script = Path(tmp).resolve()/"dispatch.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
