"""Use exact final values in the certified 99950..100549 square-root band."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import piecewise, signed_all, split_roots

SITES=signed_all.SITES
EXPECTED="4dba94b15fc1089aec5ca81bedafb100df937bfd480a9873aa4d8921c51a8f8b"


def source():
    text=signed_all.source()
    before=r""".Ltangent_\site:
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
.Lmiddle_\site:"""
    after=r""".Ltangent_\site:
    lea eax,[rdx-1400067908]
    cmp eax,120300000
    jmp .Lband_\site
    nop
.Lmiddle_\site:"""
    if text.count(before)!=2 or text.count("    .long .Lcold_root_c-.-4\n")!=1:
        raise ValueError("changed signed root body")
    text=text.replace(before,after)
    groups=[]
    for name,low,cut in (("root_a","edi",12),("root_b","ecx",13),("root_c","ecx",13)):
        groups.append(f"""    .balign 32,0x90
.Lband_{name}:
    jae .Loutside_{name}
    imul rsi,rdx,175483154
    shr rsi,45
    add esi,50125
    mov edx,esi
    imul edx,esi
    lea eax,[rdx+rsi]
    cmp {low},eax
    lea eax,[rsi+rsi+1]
    sbb eax,0
    cmp {low},edx
    sbb esi,0
    dec edx
    cmp {low},edx
    sbb eax,0
    jmp .Lcached_{name}+{cut}
.Loutside_{name}:
    imul rdx,rdx,175921861
    shr rdx,45
    add edx,50000
    jmp .Lmiddle_{name}
""")
    anchor="    .long .Lcold_root_c-.-4\n"
    return text.replace(anchor,anchor+"".join(groups))


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"band_roots.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
