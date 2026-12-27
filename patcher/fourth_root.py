"""Apply the bounded closed form only at the fourth Motion site on top of Ra."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import build,page_roots,signed_all,split_roots


PATCH=build.PATCHES/"fourth_root.S"
SITES=signed_all.SITES|{"root_d":("fourth",0x1c2ba0a,0x1c2ba10,0x1c2ba9b,0x1c2ba2d)}
EXPECTED="932491df047466e17c22d780e01faf36e0ee1ab6808e89707b60a96db32b37b2"
PRODUCT="643b918fc97b73d343f55f5120f2f8a11c2f002ac78b43b068c9403b91232b7c"
PLAN=page_roots.Placement("v27d",EXPECTED,1139,PRODUCT)


def source():
    return signed_all.source()+"\n"+PATCH.read_text()


def build_from_stock(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        script=Path(tmp).resolve()/"fourth_root.S"
        script.write_text(source())
        return split_roots.build_from_stock(raw,folder,sites=SITES,source_name=script,expected=EXPECTED)


def compact(raw,folder):
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        parent,_=build_from_stock(raw,Path(tmp).resolve()/"source")
        return page_roots.write(raw,parent,folder,PLAN)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("folder",type=Path)
    parser.add_argument("--compact",action="store_true")
    args=parser.parse_args()
    (compact if args.compact else build_from_stock)(args.stock.read_bytes(),args.folder.resolve())
