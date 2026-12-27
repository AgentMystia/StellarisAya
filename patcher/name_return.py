"""Try two ways to hold the original return word, keeping the v32c entry intact."""
from argparse import ArgumentParser
import json
from io import BytesIO
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from . import ORIGINAL,build,name_stream as previous
from .page_roots import require


SOURCE=build.PATCHES/"name_return.S"
PROOF=previous.VERIFY.with_name("proof-name-stream.json")
VERSIONS={"B":"v33b","E":"v33e"}


def reference():
    return json.loads(PROOF.read_bytes())["variants"]["C"]["manifest"]


def assemble_case(root,key,ref,base,manifest):
    require(ref==previous.basis() and key in VERSIONS,"different H or unknown return")
    s=manifest["symbols"]
    pc=s["consume"]
    args=["gcc","-c",SOURCE,"-o","step.o"]
    if key=="E":
        args.insert(1,"-DEXPLICIT")
    subprocess.run(args,cwd=root,check=True)
    cmd=["ld","-e","consume","--build-id=none","-Ttext",hex(pc),"step.o","-o","step"]
    for name,dest in dict(old_return=previous.gate.CALL+5,old_clamp=s["clamp"],
                          original_miss=previous.early.END+16).items():
        cmd.extend(["--defsym",f"{name}={dest:#x}"])
    subprocess.run(cmd,cwd=root,check=True)
    elf=ELFFile(BytesIO((root/"step").read_bytes()))
    sec,=(v for v in elf.iter_sections() if v["sh_flags"]&2 and v.data_size)
    require(sec["sh_addr"]==pc==elf["e_entry"] and sec["sh_flags"]==6 and sec.name==".text","loop placement")
    symbols=elf.get_section_by_name(".symtab")
    changed={k:symbols.get_symbol_by_name(k)[0]["st_value"] for k in previous.MARKS[2:]}
    # When reaching the loop from the first row, the return is already saved.
    start=s["prime"]
    gap=bytearray(base[start:pc])
    j=s["prime_saved"]-start
    require(gap[j]==0xeb and gap[j+1]==s["again"]-s["prime_saved"]-2,"unexpected first transfer")
    shift=changed["again"]-s["prime_saved"]-2
    require(0<shift<128,"jump width")
    gap[j+1]=shift
    return bytes(gap)+sec.data(),s|changed


def prepare(stock,folder):
    require(__debug__ and build.digest(stock)==ORIGINAL,"stock")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as directory:
        parent=previous.gate.country.build_from_stock(stock,Path(directory)/"J")
        info=previous.early.write(parent,folder/"v31h","H")
        prior=(folder/"v31h/stellaris").read_bytes()
        require(info==previous.basis(),"entry reconstruction")
        manifest=previous.write(parent,prior,folder/"v32c","C")
        base=(folder/"v32c/stellaris").read_bytes()
        require(manifest==reference() and build.digest(base)==reference()["sha256"],"return control")
        def link(tmp,key,ref):
            return assemble_case(tmp,key,ref,base,manifest)
        with patch.object(previous,"SOURCE",SOURCE),patch.object(previous,"VERSIONS",VERSIONS),\
             patch.object(previous,"assemble",link):
            for k,tag in VERSIONS.items():
                result=previous.write(parent,prior,folder/tag,k)
                print(tag,result["sha256"],hex(result["stop"]),flush=True)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    prepare(args.stock.read_bytes(),args.folder)
