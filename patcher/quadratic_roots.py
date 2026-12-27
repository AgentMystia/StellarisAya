"""Q. Compute all terminal registers for 8..31 from one product."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import piecewise, root_dispatch_cb, split_roots


SITES = root_dispatch_cb.SITES
EXPECTED = "b424828b918d932f26caca009e9e6ad38434d67ddfdb953c8519ff947f0fe70f"


def source():
    text = root_dispatch_cb.source()
    def replace(old,new):
        nonlocal text
        if text.count(old)!=2:
            raise ValueError("changed Jcb helper",old)
        text = text.replace(old,new)
    # When H >= 8, the earlier LEA has already computed H-8 in EAX.
    replace("    cmp esi,1518500250","    cmp eax,1518500242")
    replace(r"""    lea eax,[rdx-99]
    imul eax,edx
    mov edx,728
    sub edx,eax
    shr edx,9
    jmp .Lnarrow_\site""",
            r"""    /* p=n*(96-n), r=(p+800)>>9, s=(p+836)>>8.
       Rejoin at MOV RDX,RAX immediately after DIV and ADD. */
    lea esi,[rdx-96]
    imul esi,edx
    mov eax,836
    sub eax,esi
    lea esi,[rax-36]
    shr esi,9
    shr eax,8
    jmp .Lnarrow_\site+12""")
    return text


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script = Path(tmp).resolve()/"quadratic.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args=cli.parse_args()
    build_from_stock(args.stock.read_bytes(),args.folder.resolve())
