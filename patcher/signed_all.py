"""Ra. Keep Rd's B and give A and C their own strictly positive retry."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import direct_root, piecewise, split_roots


SITES=direct_root.SITES
EXPECTED="6babeae12cc0e0b54d2327532c7efcc31324498ab842cc87dcb373bb1d61279f"


def source():
    text=direct_root.source()
    old="    mov rsi,rdx\n    jmp .Lsigned_\\site"
    if text.count(old)!=2 or text.count("    jmp .Lcold_root_b\n")!=1:
        raise ValueError("changed Rd source")
    text=text.replace(old,r"    jmp .Lretry_\site")
    bodies=[]
    for site,reg in (("root_a","rdi"),("root_c","rcx")):
        bodies.append(f"""    .fill 5,1,0x90
.Lretry_{site}:
    mov rsi,rdx
    mov rax,{reg}
    cqo
    idiv rsi
    add rax,rsi
    mov rdx,rax
    sar rdx,1
    jg .Lretry_{site}
    .byte 0xe9
    .long .Lcold_{site}-.-4
""")
    return text.replace("    jmp .Lcold_root_b\n","    jmp .Lcold_root_b\n"+"".join(bodies))


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"signed_all.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
