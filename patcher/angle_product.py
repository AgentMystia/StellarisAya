"""Rebuild a local research image from the verified D2 layout and Wave object."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ORIGINAL,build,fourth_cost as parent
from .page_roots import require


VERSION="v28m"
PRODUCT="a1b51cd5bb4695e89cda560a4ae5266f0a3aa81086ade6e69add433f614bc608"
START,STOP=0x34920d8,0x3492137
ORIGIN="d168c2674dee36af3cb4ba38e5c61895adb515ef294894bb8eaceb5293989ff9"
WAVE="1fc6ba7d84eabec0c77613db43d9442d71f1716a64678ee1aed4758bdd3af394"
SOURCE="ace742b6d894487d45fd136037a8d10ed6019e0bf35d3f6bb0b9ce761526cbe8"


def encode(d2,code):
    require(__debug__ and build.digest(d2)==parent.PRODUCT,"expected verified D2")
    require(build.digest(d2[START:STOP])==ORIGIN,"changed source interval")
    require(len(code)==STOP-START==95 and build.digest(code)==WAVE,"different Wave")
    image=d2[:START]+code+d2[STOP:]
    require(build.digest(image)==PRODUCT,"different complete product")
    return image


def write(raw,d2,folder):
    from benchmarks import trig_wave
    require(__debug__ and build.digest(raw)==ORIGINAL,"different stock")
    require((trig_wave.START,trig_wave.STOP)==(START,STOP) and
            build.digest(trig_wave.SOURCE.read_bytes())==SOURCE,"wrong assembly source")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        code=trig_wave.assemble(Path(tmp))
    image=encode(d2,code)
    product=folder/"stellaris"
    with product.open("xb") as out:
        out.write(image)
    product.chmod(0o500)
    require(product.read_bytes()==image,"failed to write local image")
    manifest=dict(version=VERSION,original=ORIGINAL,sha256=PRODUCT,parent=parent.PRODUCT,
                  interval=[START,STOP],prior=ORIGIN,wave=WAVE,source=SOURCE,
                  positions=sum(a!=b for a,b in zip(d2[START:STOP],code,strict=True)))
    with (folder/"manifest.json").open("x") as out:
        json.dump(manifest,out,sort_keys=True,indent=1)
        out.write("\n")
    return image


def build_from_stock(raw,folder):
    require(__debug__ and build.digest(raw)==ORIGINAL,"unknown original")
    folder.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not folder.exists(),"use a new output directory")
    with TemporaryDirectory(dir=folder.parent) as tmp:
        d2=parent.compact(raw,Path(tmp)/"parent")
        return write(raw,d2,folder)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    result=build_from_stock(args.stock.read_bytes(),args.folder.resolve())
    print(VERSION,build.digest(result))
