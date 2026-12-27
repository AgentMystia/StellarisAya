"""Rt. Preserve Rd's signed and large paths and isolate B's 2..7 return."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import direct_root, piecewise, split_roots


SITES=direct_root.SITES
EXPECTED="aac76e4f7d271d405b34dba985b7027289e4932139c7b46c7b232c8ed0af46fc"


def source():
    first,marker,last=direct_root.source().partition(".purgem guarded\n")
    old=r"""    lea esi,[rcx+4]
    jmp .Ltiny_\site"""
    if not marker or first.count(old)!=1 or last.count("    .cfi_endproc")!=1:
        raise ValueError("changed Rd entry")
    first=first.replace(old,"    jmp .Lterminal_b")
    label=".Ltiny_\\site:\n"
    if first.count(label)!=1 or first.count("\n.text\n")!=1:
        raise ValueError("changed Rd tail")
    # Keep A's terminal bytes. There is no remaining edge to B's old
    # tail, which immediately follows the unconditional retry jump.
    first=first.replace(label,label+".ifc \\site,root_b\n    .fill 13,1,0x90\n.else\n")
    first=first.replace("\n.text\n","\n.endif\n.text\n")
    last=last.replace("    .cfi_endproc",r""".Lterminal_b:
    lea esi,[rcx+4]
    lea eax,[rcx+rcx*2+24]
    shr esi,2
    shr eax,3
    mov r10d,0xb504f333
    mov edx,eax
    shr edx,1
    cmp edx,esi
    jmp root_b_hit
    .cfi_endproc""")
    return first+marker+last


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"tiny_exit.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
