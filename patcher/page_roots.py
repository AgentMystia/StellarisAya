"""Fit one shared coordinate unwind rule in the original Linux image.

Keep both CIEs, all original FDEs, section count, program header count and
file length. Shrink only trailing DW_CFA_nop runs. No index is duplicated.
"""
from argparse import ArgumentParser
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from . import ORIGINAL,bridge_roots,build,unwind


FRAME=0x3c75f20
FIRST=(FRAME+24,FRAME+48)
CUTS=(0x4259d08,0x4259d58,0x425a178,0x425a280,0x425a3c4,0x425a3e0,0x425a490,0x425a588)
BOUND=0x425a5a0
ADDED=BOUND-32
CODE=build.CODE
SIZE=364
EXPECTED="760b0628d0ed175307266887dfba916713786c2d7cf073c8e6da2e4edc6c5528"


def require(result,*details):
    if not result:
        raise ValueError(*details)


@dataclass(frozen=True)
class Placement:
    version: str
    parent: str
    width: int
    product: str

    def __post_init__(self):
        require(type(self.width) is int and 0<self.width<build.LIMIT-CODE,"tail outside code page")
        require(self.version and len({self.parent,self.product,ORIGINAL})==3,"identical products")
        for name in (self.parent,self.product):
            require(len(name)==64 and bytes.fromhex(name).hex()==name,"invalid identity")


ORIGINAL_I=Placement("v25i",bridge_roots.EXPECTED,SIZE,EXPECTED)


def at(old):
    if old in FIRST:
        return old+(8 if old==FIRST[0] else 4)
    if CUTS[0]<=old<BOUND:
        return old-4*bisect_left(CUTS,old)
    return old


def description(width=SIZE):
    # zR, PC-relative four-byte initial location. The CIE has RIP at CFA-8.
    # One rule applies to the entire block, including the alignment bytes.
    rule=bytes((0,0x0e,0x80,1,0x86,2,0x8f,3,0x8e,4,0x8d,5,0x8c,6,0x83,7))
    require(type(width) is int and 0<width<build.LIMIT-CODE,"invalid frame coverage")
    return pack("<IIiI",28,ADDED+4-(FRAME+8),CODE-(ADDED+8),width)+rule


def headers(image,elf,width):
    # ELF64 fields in this one verified x86-64 build.
    require(elf["e_phentsize"]==56 and elf["e_shentsize"]==64,"unexpected entry sizes")
    rx=elf.get_segment(3)
    require(rx["p_type"]=="PT_LOAD" and rx["p_offset"]==rx["p_vaddr"]==build.RX_START and
            rx["p_filesz"]==rx["p_memsz"]==build.RX_END-build.RX_START and rx["p_flags"]==5,
            "unexpected code segment")
    byte_count=CODE+width-build.RX_START
    require(build.RX_END<CODE<CODE+width<build.LIMIT,"new executable page")
    pack_into("<QQ",image,elf["e_phoff"]+56*3+32,byte_count,byte_count)
    no,=[i for i,s in enumerate(elf.iter_segments()) if s["p_type"]=="PT_GNU_EH_FRAME"]
    ph=elf.get_segment(no)
    hdr=elf.get_section_by_name(".eh_frame_hdr")
    frame=elf.get_section_by_name(".eh_frame")
    require(ph["p_filesz"]==ph["p_memsz"]==hdr.data_size and
            ph["p_vaddr"]==ph["p_offset"]==hdr["sh_offset"]==hdr["sh_addr"] and
            hdr["sh_offset"]+hdr.data_size==FRAME-4 and
            frame["sh_offset"]==frame["sh_addr"]==FRAME,"unwind region")
    count=hdr.data_size+8
    pack_into("<QQ",image,elf["e_phoff"]+56*no+32,count,count)
    def entry(sec):
        return elf["e_shoff"]+64*elf.get_section_index(sec.name)
    pack_into("<Q",image,entry(hdr)+32,count)
    pack_into("<QQQ",image,entry(frame)+16,FRAME+8,FRAME+8,frame.data_size-8)


def encode(original,bridge,placement=ORIGINAL_I):
    require(__debug__ and sha256(original).hexdigest()==ORIGINAL and
            sha256(bridge).hexdigest()==placement.parent,"unknown input")
    width=placement.width
    parent=ELFFile(BytesIO(bridge)).get_segment(3)
    require(parent["p_type"]=="PT_LOAD" and parent["p_flags"]==5 and
            parent["p_offset"]==parent["p_vaddr"]==build.RX_START and
            parent["p_filesz"]==parent["p_memsz"]==CODE+width-build.RX_START,"parent code coverage")
    image=bytearray(original)
    image[build.RX_START:CODE+width]=bridge[build.RX_START:CODE+width]
    elf=ELFFile(BytesIO(original))
    headers(image,elf,width)
    b,info=unwind._info(elf)
    hdr=elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    index=unwind.index(elf)
    require(b==FRAME and info._parse_entry_at(0)["length"]==20 and
            len(index)==147531 and index[-1][0]<CODE,"unrecognized frame table")
    entries=dict(index)
    require(len(entries)==len(index) and len(set(entries.values()))==len(index),"index aliases")
    image[b+8:b+32]=original[b:b+24]
    shrink=set(FIRST+CUTS)
    next_address=b+32
    changed=0
    for pc,src in sorted(index,key=lambda x:x[1]):
        length,back=unpack_from("<II",original,src)
        cie=src+4-back
        dst=at(src)
        new_length=length
        if src in shrink:
            f=info._parse_entry_at(src-b)
            require(len(f.instructions)>=4 and all(i.opcode==0 for i in f.instructions[-4:])
                    and original[src+length:src+length+4]==bytes(4),"not four padding instructions",src)
            new_length-=4
            shrink.remove(src)
        if src in FIRST or CUTS[0]<=src<BOUND:
            if src==CUTS[0]:
                next_address=src
            require(cie==b and dst==next_address and src+8+unpack_from("<i",original,src+8)[0]==pc,
                    "nonlocal relocation",src)
            next_address=dst+new_length+4
            image[dst:next_address]=original[src:src+new_length+4]
            pack_into("<I",image,dst,new_length)
            pack_into("<i",image,dst+8,pc-dst-8)
            entries[pc]=dst
        else:
            require(dst==src and length==new_length,"unexpected movement")
        if cie==b:
            pack_into("<I",image,dst+4,dst+4-(b+8))
            changed+=1
    require(changed==110536 and not shrink and next_address==ADDED,"incomplete unwind placement")
    image[ADDED:BOUND]=description(width)
    entries[CODE]=ADDED
    pack_into("<iI",image,hdr+4,b+8-hdr-4,len(entries))
    for j,(pc,pos) in enumerate(entries.items()):
        pack_into("<ii",image,hdr+12+j*8,pc-hdr,pos-hdr)
    require(len(image)==len(original),"file length")
    actual=sha256(image).hexdigest()
    require(actual==placement.product,"unexpected page image",actual)
    return bytes(image)


def from_original(raw):
    with TemporaryDirectory() as parent:
        bridge,_=bridge_roots.build_from_stock(raw,Path(parent)/"h")
    return encode(raw,bridge)


def write(raw,bridge,folder,placement=ORIGINAL_I):
    require(not folder.exists(),"expected an unused product directory")
    image=encode(raw,bridge,placement)
    folder.mkdir(mode=0o700,parents=True)
    product=folder/"stellaris"
    with product.open("xb") as f:
        f.write(image)
    product.chmod(0o500)
    receipt=dict(original=ORIGINAL,parent=placement.parent,sha256=placement.product,
                 version=placement.version,code=CODE,size=placement.width,frame=ADDED)
    with (folder/"manifest.json").open("x") as f:
        json.dump(receipt,f,sort_keys=True,indent=1)
        f.write("\n")
    return image


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    args=cli.parse_args()
    content=from_original(args.original.read_bytes())
    print(sha256(content).hexdigest(),len(content))
