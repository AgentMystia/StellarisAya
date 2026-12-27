"""Rebuild the ordered comparison and a threshold at one of two original loop boundaries."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack,pack_into
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from . import ORIGINAL,build,name_guard as prior,unwind
from .page_roots import require


VERSIONS={"H":"v31h","D":"v31d"}
SITE,END=0x10761ca,0x1076230
START=prior.ENTRY
SOURCE=build.PATCHES/"name_entry.S"
MARKS=("splice clamp low selection entry first_row first_len first_text gate sig slow remaining load_row "
       "load_len load_text compare again vector_key vector_text reload_key reload_text unstack released").split()


def assemble(root,key):
    ref=prior.reference()
    chunks=[]
    for j in range(0,len(ref),4):
        t="word" if j==60 else "dword"
        value=int.from_bytes(ref[j:j+4],"little")
        chunks.extend([f"    cmp {t} ptr [rsi+{j}],{value:#x}","    jne .Lregular"])
    (root/"guard.inc").write_text("\n".join(chunks)+"\n")
    args=["gcc","-c",SOURCE,"-o","entry.o"]
    if key=="D":
        args.insert(1,"-DAFTER")
    require(key in VERSIONS,"unknown name entry")
    subprocess.run(args,cwd=root,check=True)
    cmd=["ld","--build-id=none","--section-start=.site="+hex(SITE),"--section-start=.route="+hex(START),
         "-e","entry","entry.o","-o","entry"]
    for symbol,pc in dict(miss=END+16,resolved=prior.SLOT,original_plt=prior.PLT,
                          key_read=prior.CALL-5,original_return=prior.CALL+5).items():
        cmd.extend(["--defsym",f"{symbol}={pc:#x}"])
    subprocess.run(cmd,cwd=root,check=True)
    elf=ELFFile(BytesIO((root/"entry").read_bytes()))
    sym=elf.get_section_by_name(".symtab")
    locations={k:sym.get_symbol_by_name(k)[0]["st_value"] for k in MARKS}
    load=[s for s in elf.iter_sections() if s["sh_flags"]&2 and s.data_size]
    require({s.name for s in load}=={".site",".route"} and all(s["sh_flags"]==6 for s in load),"loadable code")
    a,b=[elf.get_section_by_name(k) for k in (".site",".route")]
    require(a["sh_addr"]==SITE and a.data_size==END-SITE and b["sh_addr"]==START==elf["e_entry"] and
            START+b.data_size<build.LIMIT,"wrong entry layout",a.data_size,b.data_size)
    require(locations["low"]==0x10761f7 and locations["clamp"]==(0x10761d8 if key=="H" else 0x10761d0),
            "moved bound",locations)
    return a.data(),b.data(),locations


def program(symbols,end):
    # CIE at the standard leaf depth is remembered at the start. At the
    # two true table access ranges the full caller is active. Between
    # PUSH and the restoring LEA the return word points to the original
    # comparison continuation, even if a byte read faults.
    result=bytearray.fromhex("00 0a 0e20 8304 8e03 8f02")
    base=prior.country.HELPER
    parent=bytes.fromhex("0ea001 8602 8f03 8e04 8d05 8c06 8307")
    for address,ops in ((START,b"\x0b\x0a"+parent),(symbols["again"],b"\x0b"),(symbols["released"],parent)):
        require(base<address<end,"bad range")
        result.extend(pack("<BH",3,address-base)+ops)
        base=address
    return bytes(result)+bytes(-len(result)%4)


def write(base,folder,key):
    require(build.digest(base)==prior.PREVIOUS and not any(base[START:build.LIMIT]),"parent")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        head,code,symbols=assemble(Path(tmp),key)
    image=bytearray(base)
    image[SITE:END]=head
    end=START+len(code)
    image[START:end]=code
    require(image[prior.CALL:prior.CALL+7]==base[prior.CALL:prior.CALL+7] and
            image[0x10761f7:0x1076216]==base[0x10761f7:0x1076216],"different short fetch")
    elf=ELFFile(BytesIO(base))
    seg=elf.get_segment(3)
    require(seg["p_flags"]==5 and seg["p_filesz"]==seg["p_memsz"]==prior.STOP-build.RX_START,
            "input code length")
    pack_into("<QQ",image,elf["e_phoff"]+3*elf["e_phentsize"]+32,*([end-build.RX_START]*2))
    with patch.object(prior,"rules",program):
        moves=prior.frames(base,image,symbols,end)
    require(len(image)==len(base) and len(unwind.index(ELFFile(BytesIO(image))))==147533,"image size")
    info=dict(version=VERSIONS[key],key=key,sha256=build.digest(image),original=ORIGINAL,parent=prior.PREVIOUS,
              start=START,stop=end,symbols=symbols,unwind=moves,site=build.digest(head),code=build.digest(code),
              comparison=build.digest(prior.reference()),source=build.digest(SOURCE.read_bytes()),size=len(image))
    with (folder/"stellaris").open("xb") as stream:
        stream.write(image)
    (folder/"stellaris").chmod(0o500)
    with (folder/"manifest.json").open("x") as stream:
        print(json.dumps(info,sort_keys=True,indent=1),file=stream)
    return info


def prepare(stock,folder):
    require(__debug__ and build.digest(stock)==ORIGINAL,"original input")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as temp:
        original=prior.country.build_from_stock(stock,Path(temp)/"J")
        for k,key in VERSIONS.items():
            row=write(original,folder/key,k)
            print(key,row["sha256"],hex(row["stop"]),row["unwind"]["width"],flush=True)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    prepare(args.stock.read_bytes(),args.folder)
