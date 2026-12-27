"""Link the two direct mismatch exits behind the already checked H entry."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack,pack_into
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from . import ORIGINAL,build,name_entry as early,name_guard as gate
from .page_roots import require


VERSIONS={"C":"v32c","U":"v32u"}
VERIFY=gate.PROOF.parents[1]/"evidence/proof-name-entry.json"
SOURCE=build.PATCHES/"name_stream.S"
MARKS=("prime prime_saved consume remaining load_row load_len load_text compare again vector_key "
       "vector_text reload_key reload_text unstack released missed").split()


def basis():
    return json.loads(VERIFY.read_bytes())["variants"]["H"]["manifest"]


def assemble(tmp,k,ref):
    prev=ref["symbols"]
    pos=prev["slow"]+8
    require(prev["remaining"]==pos+22 and prev["remaining"]%32==0,"stream start")
    args=["gcc","-c",SOURCE,"-o","body.o"]
    if k=="U":
        args.insert(1,"-DPRIVATE_WORD")
    require(k in VERSIONS,"unknown stream")
    subprocess.run(args,cwd=tmp,check=True)
    command=["ld","-e","prime","--build-id=none","-Ttext",hex(pos),"body.o","-o","body"]
    for key,v in dict(old_return=gate.CALL+5,old_clamp=prev["clamp"],original_miss=early.END+16).items():
        command.extend(["--defsym",f"{key}={v:#x}"])
    subprocess.run(command,cwd=tmp,check=True)
    elf=ELFFile(BytesIO((tmp/"body").read_bytes()))
    code,=(s for s in elf.iter_sections() if s["sh_flags"]&2 and s.data_size)
    require(code["sh_addr"]==pos==elf["e_entry"] and code.name==".text" and code["sh_flags"]==6,
            "new link address")
    syms=elf.get_section_by_name(".symtab")
    loc={q:syms.get_symbol_by_name(q)[0]["st_value"] for q in MARKS}
    require(loc["prime"]==pos and loc["consume"]==prev["remaining"],"moved start")
    return code.data(),prev|loc


def rules(symbols,end):
    # Recover the parent between the end of the previous result and the
    # next comparison. Leaf paths hold the original return word at RSP.
    out=bytearray.fromhex("00 0a 0e20 8304 8e03 8f02")
    parent=bytes.fromhex("0ea001 8602 8f03 8e04 8d05 8c06 8307")
    cur=gate.country.HELPER
    for pos,ops in ((early.START,b"\x0b\x0a"+parent),(symbols["prime_saved"],b"\x0b"),
                    (symbols["remaining"],b"\x0a"+parent),(symbols["again"],b"\x0b"),
                    (symbols["released"],parent)):
        require(cur<pos<end,"unwind transition")
        out.extend(pack("<BH",3,pos-cur)+ops)
        cur=pos
    return bytes(out)+bytes(-len(out)%4)


def write(parent,baseline,folder,k):
    old=basis()
    require(__debug__ and build.digest(baseline)==old["sha256"] and build.digest(parent)==gate.PREVIOUS,
            "verified H and J required")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        part,sym=assemble(Path(tmp),k,old)
    start=sym["prime"]
    split=sym["slow"]
    require(baseline[split-2]==0xeb and baseline[split-1]==old["symbols"]["compare"]-split and
            baseline[split+3]==0xe9 and not any(parent[early.START:build.LIMIT]),"not the original gate")
    image=bytearray(parent)
    image[early.SITE:early.END]=baseline[early.SITE:early.END]
    image[early.START:start]=baseline[early.START:start]
    image[split-1]=start-split
    stop=start+len(part)
    require(stop<build.LIMIT,"new page")
    image[start:stop]=part
    elf=ELFFile(BytesIO(parent))
    pack_into("<QQ",image,elf["e_phoff"]+3*elf["e_phentsize"]+32,*([stop-build.RX_START]*2))
    with patch.object(gate,"rules",rules):
        moves=gate.frames(parent,image,sym,stop)
    require(len(image)==len(parent),"changed length")
    receipt=dict(version=VERSIONS[k],key=k,original=ORIGINAL,parent=gate.PREVIOUS,first=old["sha256"],
                 sha256=build.digest(image),start=early.START,stop=stop,site=old["site"],
                 code=build.digest(image[early.START:stop]),comparison=old["comparison"],
                 source=build.digest(SOURCE.read_bytes()),symbols=sym,unwind=moves,size=len(image))
    with (folder/"stellaris").open("xb") as f:
        f.write(image)
    (folder/"stellaris").chmod(0o500)
    with (folder/"manifest.json").open("x") as f:
        print(json.dumps(receipt,sort_keys=True,indent=1),file=f)
    return receipt


def prepare(raw,folder):
    require(build.digest(raw)==ORIGINAL,"stock")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as d:
        parent=gate.country.build_from_stock(raw,Path(d)/"J")
        info=early.write(parent,folder/"v31h","H")
        require(info==basis(),"different comparator control")
        baseline=(folder/"v31h/stellaris").read_bytes()
        for k,v in VERSIONS.items():
            receipt=write(parent,baseline,folder/v,k)
            print(v,receipt["sha256"],hex(receipt["stop"]),flush=True)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("folder",type=Path)
    args=parser.parse_args()
    prepare(args.stock.read_bytes(),args.folder)
