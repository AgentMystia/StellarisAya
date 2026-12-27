"""Check synchronous guard-page exceptions with five isolated same-RVA fixtures."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from struct import Struct
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,page_scan as page
from . import countdown
from .root_flow import require


SOURCE=Path(__file__).with_suffix(".cpp").resolve()
END=0x6112000
RECORD=Struct("<22Q")
MASK=(1<<64)-1
SIZES=(*range(68),108,210,337,1025)


def collect(directory,path,expected,ends):
    path=path.resolve(strict=True)
    image=path.read_bytes()
    require(build.digest(image)==expected,"wrong source")
    program=ELFFile(BytesIO(image))
    directory.mkdir(mode=0o700)
    asm=[".intel_syntax noprefix",".text"]
    sections=[]
    regions={}
    for name,(_,a,_,hit,miss) in page.SITES.items():
        # A signal exits by siglongjmp. No mutated guest register is
        # consumed by the host. Ordinary returns are a failed test.
        asm.extend([f".globl {name}",name+":","mov [rip+expected_rsp],rsp","push rcx","popfq",
                    "mov rcx,rdx","mov rdx,rsi","mov rsi,rdi"])
        if name=="econ_resource":
            asm.extend(["mov rdi,rdx","mov edx,14"])
        else:
            asm.append("mov edi,14")
        asm.extend(["mov eax,11","mov ebx,12","mov ebp,0xb471fad3",
                    *(f"mov r{i}d,{i+11}" for i in range(8,16)),f"jmp read_{name}"])
    def fragment(section,addr,start,size,actions):
        base=addr&-4096
        sections.append(f"-Wl,--section-start=.{section}={base:#x}")
        asm.extend([f'.section .{section},"ax",@progbits',f".org {addr-base},0xcc",
                    *actions,f'.incbin "{path}",{start},{size}'])
        regions[addr]=image[start:start+size]
    for key,(_,a,*_) in page.SITES.items():
        fragment("query_"+key,a,a,ends[key]-a,[f"read_{key}:"])
    if expected!=ORIGINAL:
        for name in ("sre","aya"):
            segment=program.get_section_by_name(".text."+name)
            require(segment["sh_flags"]==6,"wrong section permissions")
            fragment("scan_"+name,segment["sh_addr"],segment["sh_offset"],segment.data_size,[])
    asm.append('.section .note.GNU-stack,"",@progbits')
    (directory/"loops.S").write_text("\n".join(asm)+"\n")
    subprocess.run(["gcc","-c","loops.S","-o","loops.o"],cwd=directory,check=True)
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-c",SOURCE,"-o","probe.o"],
                   cwd=directory,check=True)
    subprocess.run(["g++","-no-pie","-Wl,--build-id=none",
                    "-Wl,--section-start=.test_table=0x6110000",*sections,"probe.o","loops.o","-o","check"],
                   cwd=directory,check=True)
    data=(directory/"check").read_bytes()
    elf=ELFFile(BytesIO(data))
    for va,chunk in regions.items():
        offset,=elf.address_offsets(va,len(chunk))
        require(data[offset:offset+len(chunk)]==chunk,"different test bytes",hex(va))
        mapped,=[s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                 s["p_vaddr"]<=va and va+len(chunk)<=s["p_vaddr"]+s["p_filesz"]]
        require(mapped["p_flags"]==5,"test mapping")
    words=subprocess.check_output([directory/"check"],cwd=directory,timeout=30)
    (directory/"rows.bin").write_bytes(words)
    return list(RECORD.iter_unpack(words)),dict(program=build.digest(data),output=build.digest(words),image=expected)


def cases():
    for key in page.SITES:
        for count in SIZES:
            for tail in range(4):
                for q in (0,1<<32,MASK-3):
                    for flags in (0x202,0xad7):
                        yield key,count,tail,q,flags


def compare(actual,reference):
    match=Counter()
    changes=Counter()
    for row,expected,(site,n,rem,q,flags) in zip(actual,reference,cases(),strict=True):
        address=page.SITES[site][1]
        idx=(q+4*n)&MASK
        arg=(14,idx) if site=="econ_resource" else (idx,14)
        prefix=(11,12,(q+4*(n+17))&MASK,arg[0],(END-4*n-rem-q)&MASK,arg[1],0xb471fad3,
                *range(19,27),address)
        require(expected[:16]==prefix and expected[18]==14 and expected[20:]==(END,2),"unexpected stock fault")
        require(n or expected[16]&0x8d5==flags&0x8d5,"lost first-read flags")
        require(row[17:]==expected[17:],"different OS data address or signal")
        match[site]+=int(row==expected)
        changes.update(i for i,(a,b) in enumerate(zip(row,expected,strict=True)) if a!=b)
    return dict(equal=dict(match),changes={str(k):v for k,v in changes.items()})


def audit(original,trials):
    result={}
    with TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        raw=original.read_bytes()
        require(build.digest(raw)==ORIGINAL,"reference digest")
        ends={k:countdown.original(raw,k)[2] for k in page.SITES}
        stock,report=collect(work/"stock",original,ORIGINAL,ends)
        result["stock"]=report|compare(stock,stock)
        for key in page.VARIANTS:
            folder=trials/key
            proof=json.loads((folder/"page_scan.json").read_bytes())
            require(proof["key"]==key and proof["original"]==ORIGINAL,"wrong page proof")
            trial,report=collect(work/key,folder/"stellaris",proof["candidate"],ends)
            status=compare(trial,stock)
            require((stock==trial)==(key!="F16"),"unexpected coverage",key)
            result[key]=report|status
        return dict(source=build.digest(SOURCE.read_bytes()),cases=len(stock),records=result)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("products",type=Path)
    opt=cli.parse_args()
    print(json.dumps(audit(opt.original,opt.products),sort_keys=True,indent=1))
