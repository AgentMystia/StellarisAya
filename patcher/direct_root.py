"""Rd. Dispatch B's nonnegative inputs >=8 with one signed branch."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import piecewise, signed_retry, split_roots


SITES=signed_retry.SITES
EXPECTED="907e7d4c7ce2965ee867be5818cb50d23abbc2c778c4c48991ed5faf99234076"


def source():
    text=signed_retry.source()
    old=r"""    /* CMP RCX,2 survives both JB and MOV RSI,RCX. */
    jl .Lnegative_\site
    cmp rcx,8
    jb .Lsmall_\site
    jmp lookup_\site
.Lsmall_\site:
    lea esi,[rcx+4]
    jmp .Ltiny_\site"""
    new=r"""    /* The first JB already consumed unsigned 0 and 1. */
    cmp rcx,8
    jge lookup_\site
    jae .Lnegative_\site
    lea esi,[rcx+4]
    jmp .Ltiny_\site
    nop"""
    if text.count(old)!=1:
        raise ValueError("changed Rb dispatch")
    return text.replace(old,new)


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"direct_root.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
