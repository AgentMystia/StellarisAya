"""Rebuild isolated Linux 27144646 combinations from the unmodified input."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from . import ORIGINAL, V23L, V23D, V23W, V23S, V24K, V24E, V24T, build, inplace, refined

LINEAR = ("linear_roots.S",inplace.ROOTS)
WORDS = ("word_update.S",{"word_update":("word_update",0x34aa332,0x34aa363,0x34aa330,0x34aa363)})
DEFS = inplace.GROUPS | {"linear":LINEAR,"words":WORDS,"steps":WORDS}
BASE_GROUPS = ("scans","release","visibility")
ORDERED_BASE="6c123880169ce68587a980a58710319f5de5e306d35ff284cd95a9bc51bcd63d"
IMAGES=dict(v23l=V23L,v23d=V23D,v23w=V23W,v23s=V23S,v24k=V24K,v24e=V24E,v24t=V24T)
GRID = {
    "grid_across": ("distance",0x25b79c5,0x25b79cb,0x25b79d4,0x25b79cb),
    "grid_forward": ("distance",0x25b7ac4,0x25b7ac7,0x25b7ad0,0x25b7ac7),
    "grid_back": ("distance",0x25b7bb9,0x25b7bbc,0x25b7bc5,0x25b7bbc),
}
VERSIONS={
    "v23l":("linear","context","insert"),
    "v23d":("linear","context","insert","grid"),
    "v23w":("linear","context","insert","grid","names"),
    "v23s":("linear","context","insert","grid","names","ordered"),
    "v24k":("insert","words"),
    "v24e":("linear","insert","words"),
    "v24t":("steps",),
}


def digest(data):
    return sha256(data).hexdigest()


def sites(version):
    groups = VERSIONS[version]
    table = {tag:values for group in groups if group in DEFS for tag,values in DEFS[group][1].items()}
    return table | (GRID if "grid" in groups else {})


def grid_blocks(folder):
    obj=folder/"distance.o"
    subprocess.run(["gcc","-c","-DZERO=1","-DTHREE=0",build.PATCHES/"distance.S","-o",obj],check=True)
    elf=ELFFile(BytesIO(obj.read_bytes()))
    if elf.get_section_by_name(".rela.distance") is not None:
        raise ValueError("unresolved grid reference")
    payload=elf.get_section_by_name(".distance").data()
    return {tag:(a,payload[a-0x25b7920:b-0x25b7920]) for tag,(_,a,b,*_) in GRID.items()}


def make(folder, raw, version):
    if digest(raw)!=ORIGINAL:
        raise ValueError("unexpected game build")
    groups=VERSIONS[version]
    base,base_map=raw,None
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        if "ordered" in groups:
            parent=work/"base"
            parent.mkdir()
            refined.make(parent,raw,BASE_GROUPS)
            base=(parent/"stellaris").read_bytes()
            base_map=json.loads((parent/"manifest.json").read_bytes())
        flags=("-DSTEP_MATCH","-DREMAKE_FLAGS") if "steps" in groups else ()
        chunks=inplace.compile_blocks(work,[g for g in groups if g in DEFS],definitions=DEFS,flags=flags)
        if "grid" in groups:
            chunks.update(grid_blocks(work))
    declared=sites(version)
    if set(chunks)!=set(declared):
        raise ValueError("incomplete combination")
    for tag,(pc,body) in chunks.items():
        _,a,b,*_=declared[tag]
        if (pc,pc+len(body))!=(a,b) or base[a:b]!=raw[a:b]:
            raise ValueError("overlapping interval or unexpected encoding",tag)
    product,regions=inplace.replace(base,chunks)
    if digest(product)!=IMAGES[version] or digest(base)!=(ORDERED_BASE if base_map else ORIGINAL):
        raise ValueError("unexpected product")
    manifest=dict(version=version,original=ORIGINAL,sha256=digest(product),base=digest(base),
                  base_map=base_map,features=groups,regions=regions)
    with (folder/"manifest.json").open("x") as f:
        json.dump(manifest,f,sort_keys=True,indent=1)
        f.write("\n")
    image=folder/"stellaris"
    with image.open("xb") as f:
        f.write(product)
    image.chmod(0o500)
    print(version, manifest["sha256"], "parent",manifest["base"],flush=True)
    return product


if __name__=="__main__":
    arg=ArgumentParser(description=__doc__)
    arg.add_argument("original", type=Path)
    arg.add_argument("version", choices=VERSIONS)
    arg.add_argument("output", type=Path)
    args=arg.parse_args()
    args.output.mkdir(mode=0o700,parents=True)
    make(args.output,args.original.read_bytes(),args.version)
