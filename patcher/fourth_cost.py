"""Use the division-free D band and a single initial positive width choice."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import build,page_roots,signed_all,split_roots


PATCH=build.PATCHES/"fourth_cost.S"
SITES=signed_all.SITES|{"root_d":("fourth",0x1c2ba04,0x1c2ba10,0x1c2ba9b,0x1c2ba2d)}
EXPECTED="04bbb92a3a7803ed04a30e15fa0f6b3312651a5b75c48711535b46da31e624fb"
PRODUCT="7789e27c157470a8105376812e6624a1718de6f524becd0d62edcc00e0e013b7"
PLAN=page_roots.Placement("v27dc",EXPECTED,1205,PRODUCT)


def source():
    return signed_all.source()+"\n"+PATCH.read_text()


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"fourth_cost.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


def compact(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        bridge,_=build_from_stock(raw,Path(tmp).resolve()/"source")
        return page_roots.write(raw,bridge,folder,PLAN)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("folder",type=Path)
    parser.add_argument("--compact",action="store_true")
    args=parser.parse_args()
    (compact if args.compact else build_from_stock)(args.stock.read_bytes(),args.folder.resolve())
