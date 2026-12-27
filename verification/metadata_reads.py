"""Check direct references to the repacked frame data, not pointer provenance."""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, V25I, build, packed_roots, unwind
from .root_flow import require


HEADERS=((264,280),(712,728))
FRAMES=(0x3b55cb8,0x430bff0)
RANGES=HEADERS+(FRAMES,)
MODRM=re.compile(b"["+re.escape(bytes(range(5,64,8)))+b"]")
DIS=Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail=True


def overlap(address, length, ranges=RANGES):
    return any(lo<address+length and address<hi for lo,hi in ranges)


def near(data,lo,hi):
    # A relative reference uses mod=00 r/m=101 followed by disp32.
    # Include ten possible trailing bytes and memory widths up to 64 bytes.
    for m in MODRM.finditer(data,lo+1,hi-4):
        k=m.start()
        target=k+5+unpack_from("<i",data,k+1)[0]
        if (FRAMES[0]-73<=target<FRAMES[1] or HEADERS[0][0]-73<=target<HEADERS[-1][1]):
            yield k


def decode(data,lo,hi,offsets):
    """Only the containing instruction may interpret a byte as ModR/M."""
    offsets=sorted(offsets,reverse=True)
    seen=[]
    for pc,n,_,_ in DIS.disasm_lite(data[lo:hi],lo):
        if not offsets:
            break
        if pc+n<=offsets[-1]:
            continue
        instruction,=DIS.disasm(data[pc:pc+n],pc)
        while offsets and offsets[-1]<pc+n:
            k=offsets.pop()
            require(k>=pc,"instruction overlap")
            if not instruction.modrm_offset or pc+instruction.modrm_offset!=k:
                continue
            for op in instruction.operands:
                if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:
                    continue
                address=pc+n+op.mem.disp
                require(0<op.size<=64,"operand width",hex(pc))
                require(not overlap(address,op.size),"metadata operand",hex(pc),hex(address))
                seen.append(dict(pc=hex(pc),mnemonic=instruction.mnemonic,
                                 address=hex(address),width=op.size))
    require(not offsets,"undecoded possible operand",hex(lo))
    return seen


def moves(elf,data):
    symbols=[s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(not any(overlap(p,1) for p in symbols),"metadata symbol")
    counts=Counter()
    kinds=Counter()
    adjacent=set()
    for key in (".rela.dyn",".rela.plt"):
        for at,info,addend in iter_unpack("<QQq",elf.get_section_by_name(key).data()):
            counts[key]+=1
            kind=info&0xffffffff
            require(kind in (1,6,7,8,18),"unexpected relocation width",kind)
            kinds[kind]+=1
            require(not overlap(at,8),"metadata relocation",hex(at))
            for pointer in {addend,symbols[info>>32]+addend}:
                require(not overlap(pointer,1),"metadata address",hex(at))
                if overlap(pointer,64):
                    adjacent.add((at,pointer))
    require(adjacent=={(0x47c5880,FRAMES[0]-31)},"unexpected nearby target",sorted(adjacent))
    ro=elf.get_section_by_name(".rodata")
    require(ro["sh_addr"]==ro["sh_offset"] and ro["sh_addr"]+ro.data_size==FRAMES[0],
            "read-only section boundary")
    end=FRAMES[0]
    text=data[end-31:end]
    require(text.find(bytes(1))==30 and all(32<=x<127 for x in text[:30]),"terminal string")
    return dict(symbols=len(symbols),relocations=dict(counts),kinds=dict(kinds),
                adjacent=dict(slot="0x47c5880",offset=-31,first_zero=30))


def audit(data):
    elf=ELFFile(BytesIO(data))
    require(elf["e_phoff"]==64 and elf["e_phentsize"]==56 and
            HEADERS==tuple((64+56*j+32,64+56*j+48) for j in (3,11)) and
            elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]==FRAMES[0] and
            elf.get_section_by_name(".gcc_except_table")["sh_addr"]==FRAMES[1],"metadata span")
    seg,=[s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and s["p_flags"]&1]
    require(seg["p_vaddr"]==seg["p_offset"]==build.RX_START,"identity code layout")
    hi=build.RX_START+seg["p_filesz"]
    index=unwind.index(elf)
    groups=defaultdict(list)
    for k in near(data,build.RX_START,hi):
        i=bisect_right(index,(k,1<<40))-1
        require(i>=0,"possible operand before first frame",hex(k))
        pc,off=index[i]
        length,=unpack_from("<I",data,off+12)
        require(pc<=k<pc+length,"operand outside function",hex(k))
        groups[pc,pc+length].append(k)
    decoded=[row for (lo,hi),ks in groups.items() for row in decode(data,lo,hi,ks)]
    return dict(identity=build.digest(data),stop=hex(hi),candidates=sum(map(len,groups.values())),
                functions=len(groups),decoded=decoded,overlaps=0,**moves(elf,data))


if __name__=="__main__":
    arg=ArgumentParser(description=__doc__)
    arg.add_argument("files",type=Path,nargs="+")
    args=arg.parse_args()
    labels={ORIGINAL:"original",V25I:"v25i",**{x.product:x.version for x,_ in packed_roots.PAIRS.values()}}
    report={}
    for path in args.files:
        data=path.read_bytes()
        label=labels[build.digest(data)]
        require(label not in report,"duplicate input")
        report[label]=audit(data)
    print(json.dumps(report,sort_keys=True,indent=1))
