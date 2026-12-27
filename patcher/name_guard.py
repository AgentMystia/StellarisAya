"""Local 27144646 candidate with a resolved-short-implementation gate.

Perform all transformations on a fresh image. The existing country frame
is the last by code address. Extend its recovery program without adding an
index slot or moving any record carrying a personality or cleanup pointer.
"""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from . import ORIGINAL,build,flag_carry_product as country,unwind
from .page_roots import require
from benchmarks import name_chain as chain,name_minimum,name_short


PREVIOUS="e66f201625692109bdfc388f864927c4ea5d2853f1474b8aa0958ac4900fe0e2"
PLT,SLOT,CALL=0x8023e0,0x47c71f0,0x1076221
STOP=country.HELPER+385
ENTRY=0x3829da0
HOT=0x3829ec0
QUALIFY=32
VERSIONS={"P":"v30p","L":"v30l"}
PROOF=build.PATCHES.parent/"benchmarks/name-chain.json"
ASM=build.PATCHES.parent/"benchmarks/name_chain.S"


def link(at,inst,to):
    return inst+pack("<i",to-at-len(inst)-4)


def reference():
    """The entry is readable and stable under the tested local loader."""
    code=name_minimum.body()[:62]
    name_short.libc.decode(code,0,True)
    d=json.loads(PROOF.read_bytes())["inputs"]
    require(d["stock"]==ORIGINAL and d["binding"]["slot"]==hex(SLOT) and
            d["sources"][ASM.name]==build.digest(ASM.read_bytes()),"incorrect chain inputs")
    return code


def gate(short):
    """Use only the caller-private key pointer as temporary storage.

    The original RSI is reloaded before either target, RAX is never
    clobbered, and TEST on RDX restores the original arithmetic flags for
    the PLT. An unresolved slot is not aligned and is never dereferenced.
    """
    require(len(short)==62,"comparison length")
    out=bytearray()
    # Fix the two cold destinations before emitting direct branches. Long
    # jumps do not depend on linker relaxation.
    marks={}
    edges=[]
    def here():
        return ENTRY+len(out)
    def jump(op,key):
        edges.append((here(),op,key))
        out.extend(op+bytes(4))
    out.extend(bytes.fromhex("83fb")+bytes((QUALIFY,)))  # cmp ebx,32
    jump(b"\x0f\x82","generic")
    out.extend(bytes.fromhex("4883fd20"))              # cmp rbp,32
    jump(b"\x0f\x87","generic")
    marks["target"]=here()
    out.extend(link(here(),bytes.fromhex("488b35"),SLOT))
    out.extend(bytes.fromhex("4885f6"))                # test rsi,rsi
    jump(b"\x0f\x84","unknown")
    out.extend(bytes.fromhex("40f6c63f"))              # test sil,63
    jump(b"\x0f\x85","unknown")
    marks["signature"]=here()
    for n in range(0,60,4):
        out.extend(bytes((0x81,0x7e,n))+short[n:n+4])
        jump(b"\x0f\x85","unknown")
    out.extend(bytes.fromhex("66817e3c")+short[60:])
    jump(b"\x0f\x85","unknown")
    marks["accepted"]=here()
    out.extend(bytes.fromhex("488b742468 4885d2"))
    out.extend(link(here(),b"\xe9",HOT))
    marks["unknown"]=here()
    out.extend(bytes.fromhex("488b742468"))
    marks["generic"]=here()
    out.extend(bytes.fromhex("4885d2"))
    out.extend(link(here(),b"\xe9",PLT))
    require(here()<=HOT,"guard size",len(out))
    for pc,op,key in edges:
        at=pc-ENTRY
        out[at:at+len(op)+4]=link(pc,op,marks[key])
    marks["limit"]=here()
    return out.ljust(HOT-ENTRY,b"\xcc"),marks


def code(tmp,name):
    short=reference()
    head,marks=gate(short)
    measured=json.loads(PROOF.read_bytes())["inputs"]
    baseline=chain.assemble(tmp)
    require(build.digest(baseline[0])==measured["block"] and baseline[2]==measured["locations"],
            "different measured implementation")
    with patch.dict(chain.ADDRESS,{name:HOT}):
        body,positions=chain.arm(tmp,name)
    origin=chain.ADDRESS[name]
    expected=bytearray(baseline[0][origin-name_short.HOST:origin-name_short.HOST+len(body)])
    require(positions=={k:v-origin+HOT for k,v in measured["locations"][name].items()},
            "linked label mismatch")
    # A new link moves only the long-key branch and P's LEA. They cross
    # the caller address, so the LEA displacement now has a negative sign.
    if name=="P":
        pc=positions["again"]-8
        expected[pc-HOT:pc-HOT+7]=link(pc,bytes.fromhex("488d05"),CALL+5)
    expected[positions["other"]-HOT:]=link(positions["other"],b"\xe9",PLT)
    require(expected==body,"operation changed during relocation")
    require(HOT+len(body)<build.LIMIT,"helper crosses original page")
    return bytes(head)+body,marks|positions


def recovered_ranges(symbols,stop):
    """Locations where the original table walk is running at the parent SP."""
    # At the end of LEA RSP,[RSP+8] the index increment and its bound
    # check are already in the parent frame. P reads the slot first.
    first=symbols["next_entry"]+5+(5 if symbols["again"]-symbols["load_key"]==13 else 0)
    require(symbols["load_row"]-first==9,"index increment and length test")
    inside=((first,symbols["again"]),(symbols["empty"],symbols["exhausted"]-1),
            (symbols["exhausted"],symbols["other"]-1))
    last=ENTRY
    result=[]
    for a,b in inside:
        require(last<a<b<stop,"overlap")
        result.extend([(last,a,False),(a,b,True)])
        last=b
    return result+[(last,stop,False)]


def rules(symbols,end):
    # Same simple zR CIE as the country lookup. Preserve the old lookup's
    # rule until ENTRY, then restore the CIE (CFA=RSP+8 and RA=CFA-8).
    data=bytearray.fromhex("00 0a 0e20 8304 8e03 8f02")
    pc=country.HELPER
    for start,stop,inside in recovered_ranges(symbols,end):
        dist=start-pc
        require(0<dist<=65535,"CFA steps")
        if dist<64:
            data.append(0x40+dist)
        elif dist<256:
            data.extend((2,dist))
        else:
            data.extend(b"\x03"+pack("<H",dist))
        if inside:
            data.extend(bytes.fromhex("0a 0ea001 8602 8f03 8e04 8d05 8c06 8307"))
        else:
            data.append(0x0b)
        pc=start
    data.extend(bytes(-len(data)%4))
    return bytes(data)


def plain_runs(raw,pairs,base):
    seq=[]
    last=0
    for pc,pos in sorted(pairs,key=lambda x:x[1]):
        n,back=unpack_from("<II",raw,pos)
        end=pos+n+4
        plain=pos+4-back==base and raw[pos+16]==0 and pos+8+unpack_from("<i",raw,pos+8)[0]==pc
        if seq and (pos!=last or not plain or pos<=country.pages.ADDED<end):
            yield seq
            seq=[]
        if plain and pc!=country.HELPER:
            seq.append((pc,pos,end))
        last=end
    if seq:
        yield seq


def spare(raw,entries,base,reader,wanted):
    """Use verified trailing DW_CFA_nop instructions only."""
    for group in sorted(plain_runs(raw,entries,base),key=len,reverse=True):
        eligible=[(i,p,e) for i,(_,p,e) in enumerate(group)
                  if e-p>=24 and raw[e-4:e]==bytes(4) and e!=country.pages.ADDED]
        if len(eligible)*4<wanted:
            continue
        cut={}
        for i,p,e in eligible:
            ops=reader._parse_entry_at(p-base).instructions
            if len(ops)>=4 and all(not op.opcode for op in ops[-4:]):
                cut[p]=i
                if len(cut)*4==wanted:
                    return group[min(cut.values()):max(cut.values())+1],set(cut)
    raise ValueError("no continuous plain frame region",wanted)


def frames(raw,image,symbols,end):
    elf=ELFFile(BytesIO(raw))
    entries=unwind.index(elf)
    base,reader=unwind._info(elf)
    ix=dict(entries)
    helper=country.HELPER
    old=ix[helper]
    require(old==country.pages.ADDED and entries[-1]==(helper,old) and
            len(ix)==len(entries)==147533 and base==country.pages.CIE+8,"country recovery input")
    older=raw[old:old+28]
    require(older[16:]==bytes.fromhex("00 0e20 8304 8e03 8f02 000000") and
            unpack_from("<I",older,12)[0]==STOP-helper,"country frame")
    # Absorb only the retired descriptor bytes into the preceding plain
    # record as CFA padding. No code spans or exception data change there.
    before=max(pos for _,pos in entries if pos<old)
    size,back=unpack_from("<II",raw,before)
    require(before+size+4==old and before+4-back==base and not raw[before+16],"country predecessor")
    pack_into("<I",image,before,size+28)
    image[old:old+28]=bytes(28)
    program=rules(symbols,end)
    wanted=len(program)+16
    group,cut=spare(raw,entries,base,reader,wanted)
    dest=group[0][1]
    for pc,at,limit in group:
        require(at!=before and dest<=at and at+8+unpack_from("<i",raw,at+8)[0]==pc,"moving input")
        keep=limit-at-4*(at in cut)
        image[dest:dest+keep]=pack("<IIi",keep-4,dest+4-base,pc-dest-8)+raw[at+12:at+keep]
        ix[pc]=dest
        dest+=keep
    require(dest+wanted==group[-1][2],"unwind capacity")
    image[dest:dest+wanted]=pack("<IIiI",wanted-4,dest+4-base,helper-dest-8,end-helper)+program
    ix[helper]=dest
    hdr=elf.get_section_by_name(".eh_frame_hdr")["sh_offset"]
    for i,(pc,src) in enumerate(entries):
        if src!=ix[pc]:
            pack_into("<i",image,hdr+12+i*8+4,ix[pc]-hdr)
    return dict(placement=dest,previous=before,width=wanted,cuts=sorted(cut),interval=[group[0][1],dest+wanted])


def encode(parent,name,tmp):
    require(__debug__ and build.digest(parent)==PREVIOUS and name in VERSIONS and
            parent[CALL:CALL+5]==link(CALL,b"\xe8",PLT) and
            not any(parent[STOP:build.LIMIT]),"wrong country image")
    body,syms=code(tmp,name)
    data=bytearray(parent)
    data[CALL:CALL+5]=link(CALL,b"\xe8",ENTRY)
    end=ENTRY+len(body)
    data[ENTRY:end]=body
    elf=ELFFile(BytesIO(parent))
    seg=elf.get_segment(3)
    require(seg["p_flags"]==5 and seg["p_type"]=="PT_LOAD" and
            seg["p_vaddr"]==seg["p_offset"]==build.RX_START and
            seg["p_filesz"]==seg["p_memsz"]==STOP-build.RX_START,"input executable segment")
    pack_into("<QQ",data,elf["e_phoff"]+3*elf["e_phentsize"]+32,*([end-build.RX_START]*2))
    moves=frames(parent,data,syms,end)
    require(len(data)==len(parent),"length")
    record=dict(version=VERSIONS[name],key=name,original=ORIGINAL,parent=PREVIOUS,sha256=build.digest(data),
                size=len(data),start=ENTRY,stop=end,symbols=syms,assembly=build.digest(ASM.read_bytes()),
                unwind=moves,code=build.digest(body),comparison=build.digest(reference()),threshold=QUALIFY,
                prior=build.digest(PROOF.read_bytes()))
    return bytes(data),record


def write(parent,name,folder):
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as d:
        data,record=encode(parent,name,Path(d))
    with (folder/"stellaris").open("xb") as stream:
        stream.write(data)
    (folder/"stellaris").chmod(0o500)
    with (folder/"manifest.json").open("x") as stream:
        print(json.dumps(record,sort_keys=True,indent=1),file=stream)
    return record


def build_all(raw,folder):
    require(build.digest(raw)==ORIGINAL,"expected unmodified 27144646")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as d:
        parent=country.build_from_stock(raw,Path(d)/"J")
        for key,label in VERSIONS.items():
            entry=write(parent,key,folder/label)
            print(label,entry["sha256"],entry["unwind"],flush=True)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    build_all(args.stock.read_bytes(),args.folder)
