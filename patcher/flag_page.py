"""Add a precise word scan to compact Ra, using only existing load pages."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import subprocess

from elftools.elf.elffile import ELFFile

from . import V25RA,build,packed_roots,page_roots,unwind
from .page_roots import require


START,HEAD,EDGE,MISS,HIT,RELAY=0x2d7f290,0x2d7f2f0,0x2d7f2fd,0x2d7f2ff,0x2d7f307,0x2d7f313
HELPER=0x3829c00
PARENT=packed_roots.RA
VARIANTS=("Z4","Z8","Z16")
SOURCE=build.PATCHES/"flag_page.S"
CIE=page_roots.FRAME+8
FIRST=(0x3c75f78,0x3c75f90)
SMALL=0x41b1478
EXTENDED=0x41b26f4
CUT=(0x4249174,0x42494a4,0x42494c8,0x42494e8,0x4249548,0x42495b8,0x4249734)
END=0x4249780
ADDED=END-28


def assemble(folder,variant):
    require(variant in VARIANTS,"unknown width")
    source=SOURCE.resolve()
    subprocess.run(["gcc","-c","-DWIDTH="+variant[1:],source,"-o","flag.o"],cwd=folder,check=True)
    args=["ld","--build-id=none","-e","flag_page","-Ttext",hex(HELPER),"-o","linked","flag.o"]
    for name,pc in (("head",HEAD),("miss",MISS),("hit",HIT)):
        args+=["--defsym",f"flag_{name}={pc:#x}"]
    subprocess.run(args,cwd=folder,check=True)
    with (folder/"linked").open("rb") as f:
        elf=ELFFile(f)
        text,=[s for s in elf.iter_sections() if s["sh_flags"]&2 and s.data_size]
        require(text["sh_addr"]==elf["e_entry"]==HELPER and text["sh_flags"]==6 and
                text.name==".text" and 0<text.data_size<build.LIMIT-HELPER,"bad assembly")
        return text.data()


def extent(image,elf,size):
    frame=elf.get_section_by_name(".eh_frame")
    head=elf.get_section_by_name(".eh_frame_hdr")
    rx=elf.get_segment(3)
    width=build.CODE+PARENT.width-build.RX_START
    require(rx["p_vaddr"]==rx["p_offset"]==build.RX_START and rx["p_flags"]==5 and
            rx["p_filesz"]==rx["p_memsz"]==width and build.CODE+PARENT.width<HELPER and
            0<size<build.LIMIT-HELPER,"wrong code placement")
    index,=[j for j,s in enumerate(elf.iter_segments()) if s["p_type"]=="PT_GNU_EH_FRAME"]
    seg=elf.get_segment(index)
    require(seg["p_filesz"]==seg["p_memsz"]==head.data_size and
            seg["p_vaddr"]==seg["p_offset"]==head["sh_addr"]==head["sh_offset"] and
            head["sh_offset"]+head.data_size==CIE-4 and
            frame["sh_offset"]==frame["sh_addr"]==CIE,"bad frame placement")
    for j,n in ((3,HELPER+size-build.RX_START),(index,head.data_size+8)):
        pack_into("<QQ",image,elf["e_phoff"]+j*elf["e_phentsize"]+32,n,n)
    def section(record):
        return elf["e_shoff"]+elf.get_section_index(record.name)*elf["e_shentsize"]
    pack_into("<Q",image,section(head)+32,head.data_size+8)
    pack_into("<QQQ",image,section(frame)+16,CIE+8,CIE+8,frame.data_size-8)


def frames(image,source,elf,size):
    """Trim NOPs in three separate runs. Never move a record with LSDA."""
    offset,tables=unwind._info(elf)
    old=unwind.index(elf)
    index=dict(old)
    require(offset==CIE and len(index)==len(old)==147532 and max(index)==build.CODE and
            index[START]==EXTENDED and tables._parse_entry_at(0)["length"]==20,
            "different Ra index")
    image[CIE+8:CIE+32]=source[CIE:CIE+24]
    cuts=set(FIRST+(SMALL,)+CUT)
    delta=8
    seen=0
    last=CIE+24
    for pc,src in sorted(old,key=lambda pair:pair[1]):
        n,back=unpack_from("<II",source,src)
        stop=src+n+4
        cie=src+4-back
        moved=delta or src in cuts
        dst=src+delta
        if moved:
            require(cie==CIE and not source[src+16] and
                    src+8+unpack_from("<i",source,src+8)[0]==pc and
                    (last==src or src in (SMALL,CUT[0])),"noncontiguous plain frame",hex(src))
            last=stop
            payload=source[src+12:stop]
            if src in cuts:
                record=tables._parse_entry_at(src-CIE)
                require(len(record.instructions)>=4 and all(not i.opcode for i in record.instructions[-4:]) and
                        payload[-4:]==bytes(4),"missing trailing padding",hex(src))
                payload=payload[:-4]
                cuts.remove(src)
            if src==EXTENDED:
                require(pc==START and delta==-4 and payload[-2:]==bytes(2) and
                        unpack_from("<I",payload)[0]==RELAY-START,"old relay range")
                payload=pack("<I",RELAY+5-START)+payload[4:-2]+bytes.fromhex("410e20000000")
            delta+=len(payload)-(n-8)
            image[dst:stop+delta]=pack("<IIi",8+len(payload),0,pc-dst-8)+payload
            index[pc]=dst
            if src in (FIRST[-1],EXTENDED):
                require(delta==0,"unbalanced row movement")
            if stop==END:
                require(stop+delta==ADDED,"new rule placement")
                delta=0
        if cie==CIE:
            pack_into("<I",image,dst+4,dst+4-CIE-8)
            seen+=1
    require(seen==110537 and not cuts and not delta and last==END,"incomplete movement")
    rule=bytes.fromhex("00 0e20 8304 8e03 8f02 000000")
    image[ADDED:END]=pack("<IIiI",24,ADDED+4-CIE-8,HELPER-ADDED-8,size)+rule
    index[HELPER]=ADDED
    header=elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    pack_into("<iI",image,header+4,CIE+8-header-4,len(index))
    for j,(pc,address) in enumerate(index.items()):
        pack_into("<ii",image,header+12+j*8,pc-header,address-header)


def construct(data,folder,variant):
    require(__debug__ and build.digest(data)==PARENT.product==V25RA and variant in VARIANTS,
            "expected compact Ra and a known width")
    require(data[EDGE:MISS]==bytes.fromhex("75f1") and
            data[RELAY:RELAY+10]==bytes.fromhex("662e0f1f840000000000") and
            not any(data[build.CODE+PARENT.width:build.LIMIT]),"unexpected padding")
    folder.mkdir(mode=0o700,parents=True)
    tail=assemble(folder,variant)
    elf=ELFFile(BytesIO(data))
    image=bytearray(data)
    image[EDGE+1]=RELAY-MISS
    image[RELAY:RELAY+10]=b"\xe9"+pack("<i",HELPER-RELAY-5)+bytes.fromhex("0f1f440000")
    image[HELPER:HELPER+len(tail)]=tail
    extent(image,elf,len(tail))
    frames(image,data,elf,len(tail))
    require(len(image)==len(data),"file length changed")
    report=dict(parent=V25RA,image=build.digest(image),key=variant,width=len(tail),
                helper=build.digest(tail),entry=hex(HELPER))
    product=folder/"stellaris"
    with product.open("xb") as f:
        f.write(image)
    product.chmod(0o500)
    (folder/"manifest.json").write_text(json.dumps(report,sort_keys=True,indent=1)+"\n")
    return report


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("parent",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    parent=args.parent.read_bytes()
    for key in VARIANTS:
        print(construct(parent,args.output/key,key),flush=True)
