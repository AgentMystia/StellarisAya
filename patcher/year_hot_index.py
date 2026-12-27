"""Two independent 54-byte register-only versions of the ship relation index."""
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from . import angle_product,build
from .page_roots import require


START,JOIN,END = 0x1ca2b53,0x1ca2b81,0x1ca2b89
SOURCE = build.PATCHES/"year_hot_index.S"


def assemble(kind):
    require(kind in ("F","X"),"wrong ship index candidate")
    with TemporaryDirectory() as here:
        obj = Path(here)/"index.o"
        opt = ["-DEXCHANGE"] if kind=="X" else []
        subprocess.run(["gcc","-c","-fPIC",*opt,SOURCE,"-o",obj],check=True)
        elf = ELFFile(BytesIO(obj.read_bytes()))
        section = elf.get_section_by_name(".ship_index")
        require(section["sh_flags"]==6 and section.data_size==END-START==54 and
                not any(s["sh_type"] in ("SHT_RELA","SHT_REL") for s in elf.iter_sections()),
                "unexpected helper assembly")
        return section.data()


def construct(m,folder,kind):
    require(__debug__ and build.digest(m)==angle_product.PRODUCT,"expected M")
    body = assemble(kind)
    require(body[-8:]==m[JOIN:END],"different final XOR or IMUL")
    image = m[:START]+body+m[END:]
    folder.mkdir(mode=0o700,parents=True)
    dest = folder/"stellaris"
    with dest.open("xb") as stream:
        stream.write(image)
    dest.chmod(0o500)
    note = dict(parent=angle_product.PRODUCT,candidate=build.digest(image),kind=kind,
                source=build.digest(SOURCE.read_bytes()),body=build.digest(body),
                region=[START,END],common=JOIN,changed=sum(a!=b for a,b in zip(m[START:END],body,strict=True)))
    with (folder/"manifest.json").open("x") as stream:
        print(json.dumps(note,sort_keys=True,indent=1),file=stream)
    return image
