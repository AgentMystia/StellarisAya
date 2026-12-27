"""Rb. A short negative-dividend loop for B with only positive divisors."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import piecewise, quadratic_roots, split_roots


SITES = quadratic_roots.SITES
EXPECTED = "90e6de41797607779f9c5155096ddc82883ef67c4ab84c5a68e9755e010ce129"


def source():
    first,marker,last = quadratic_roots.source().partition(".purgem guarded\n")
    old = "    mov rsi,rdx\n    jmp .Lsigned_\\site"
    if not marker or first.count(old)!=1 or last.count("    .cfi_endproc")!=1:
        raise ValueError("changed Q gates")
    first=first.replace(old,".ifc \\site,root_b\n    jmp .Lretry_b\n.else\n"+old+"\n.endif")
    last=last.replace("    .cfi_endproc",r"""    /* Same CFA and saved slots at B and C. Only the positive
       retry in B may reach this block. Never divide by z <= 0 here. */
.Lretry_b:
    mov rsi,rdx
    mov rax,rcx
    cqo
    idiv rsi
    add rax,rsi
    mov rdx,rax
    sar rdx,1
    jg .Lretry_b
    jmp .Lcold_root_b
    .cfi_endproc""")
    return first+marker+last


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"signed_retry.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
