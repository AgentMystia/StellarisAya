"""Jcb. Retain Jc's C and split B on the incoming signed comparison."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import piecewise, root_dispatch_c, split_roots


EXPECTED = "41d2ce00f1af500ca6a2e876fc029a8fe4146c5b361e6dd4dff21fa8a62dc89c"
SITES = root_dispatch_c.SITES | {
    "root_b": ("split", 0x1c2bb6b,0x1c2bbb8,0x1c2bce9,0x1c2bce9),
}


def source():
    # Only the first macro is used for A and B. Keep C's own source intact.
    text,marker,rest = root_dispatch_c.source().partition(".purgem guarded\n")
    if not marker:
        raise ValueError("missing C definition")
    def replace(old,new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError("changed A/B macro",old)
        text = text.replace(old,new)
    replace(r"""    cmp rcx,8
    jae lookup_\site
    lea eax,[rcx+rcx*2+24]
    jmp .Ltiny_\site""",
            r"""    /* CMP RCX,2 survives both JB and MOV RSI,RCX. */
    jl .Lnegative_\site
    cmp rcx,8
    jb .Lsmall_\site
    jmp lookup_\site
.Lsmall_\site:
    lea esi,[rcx+4]
    jmp .Ltiny_\site
.Lnegative_\site:
    shr rsi,1""")
    replace(r".Lgate_\site+0x179",r".Lgate_\site+0x17e")
    replace(r""".Ltiny_\site:
    shr esi,1
    inc esi""",r""".Ltiny_\site:
.ifc \site,root_b
    lea eax,[rcx+rcx*2+24]
    shr esi,2
.else
    shr esi,1
    inc esi
.endif""")
    replace("    .fill 4,1,0x90","    nop")
    replace("    shr rsi,31",r""".ifc \site,root_b
    shr rsi,32
.else
    shr rsi,31
.endif""")
    return text+marker+rest


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script = Path(tmp).resolve()/"dispatch_cb.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
