"""Linux guard-page faults at the original WORD comparison, with unaligned tails."""
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from io import BytesIO

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build
from .flag_page_layout import TARGETS,HEAD,TAIL,HELPER
from .page_scan_native import MASK,RECORD,END,SOURCE as BASE_SOURCE
from .root_flow import require


SOURCE=Path(__file__).with_suffix(".cpp")
SIZES=(*range(70),128,337,1025,2047,2048,2049,4095)


def process(folder,data,width):
    folder.mkdir()
    prefix,sep,_=BASE_SOURCE.read_text().partition("static void exercise(")
    require(sep and "static void capture(" in prefix,"missing common recorder")
    source=prefix+SOURCE.read_text()
    (folder/"probe.cpp").write_text(source)
    asm=[".intel_syntax noprefix",".text",".globl flag_query","flag_query:",
         "mov [rip+expected_rsp],rsp","push rcx","popfq","mov rax,rsi","mov rcx,rdx","mov rdx,rdi",
         "mov ebx,0x9867","mov esi,12","mov edi,13","mov ebp,14",
         *(f"mov r{i}d,{i+11}" for i in range(8,16)),"jmp word_compare"]
    link=[]
    chunks={"site":(HEAD,data[HEAD:TAIL+13])}
    if width:
        chunks["extra"]=HELPER,data[HELPER:HELPER+width]
    for name,(addr,payload) in chunks.items():
        (folder/(name+".bin")).write_bytes(payload)
        link.append(f"-Wl,--section-start=.scan_{name}={addr&-4096:#x}")
        asm.extend([f'.section .scan_{name},"ax",@progbits',f".org {addr%4096},0xcc"])
        if name=="site":
            asm.append("word_compare:")
        asm.append(f'.incbin "{name}.bin"')
    asm.append('.section .note.GNU-stack,"",@progbits')
    (folder/"loops.S").write_text("\n".join(asm)+"\n")
    # Give each local object a stable name. The linker's file symbol for
    # the assembly unit otherwise contains a different temporary suffix.
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror",
                    "-c","probe.cpp","-o","probe.o"],cwd=folder,check=True)
    subprocess.run(["gcc","-c","loops.S","-o","loops.o"],cwd=folder,check=True)
    subprocess.run(["g++","-no-pie","-Wl,--build-id=none","-Wl,--section-start=.test_table=0x6110000",
                    *link,"probe.o","loops.o","-o","verify"],cwd=folder,check=True)
    binary=(folder/"verify").read_bytes()
    elf=ELFFile(BytesIO(binary))
    for address,body in chunks.values():
        pos,=elf.address_offsets(address,len(body))
        require(binary[pos:pos+len(body)]==body,"wrong guest code")
        p,=[seg for seg in elf.iter_segments() if seg["p_type"]=="PT_LOAD" and
            seg["p_vaddr"]<=address and address+len(body)<=seg["p_vaddr"]+seg["p_filesz"]]
        require(p["p_flags"]==5,"unexpected code permissions")
    rows=subprocess.check_output(["./verify"],cwd=folder,timeout=30)
    return list(RECORD.iter_unpack(rows)),dict(runner=build.digest(binary),output=build.digest(rows))


def expected():
    for count in SIZES:
        for tail in (0,1):
            for q in (0,1<<32,1<<63,MASK-3):
                for status in (0x202,0xad7):
                    yield count,tail,q,status


def audit(stock,folder):
    require(build.digest(stock)==ORIGINAL,"reference")
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        baseline,item=process(work/"original",stock,0)
        for row,(count,tail,q,flags) in zip(baseline,expected(),strict=True):
            values=((q+count)&MASK,0x9867,(q+count+17)&MASK,(END-2*(count+q)-tail)&MASK,
                    12,13,14,*range(19,27),HEAD)
            require(row[:16]==values and row[18]==14 and row[20:]==(END,2),"unexpected original fault")
            require(count or row[16]&0x8d5==flags&0x8d5,"wrong initial flags")
        records=dict(original=item|dict(product=ORIGINAL))
        for k,(size,digest) in TARGETS.items():
            blob=(folder/k/"stellaris").read_bytes()
            require(build.digest(blob)==digest,"candidate")
            result,item=process(work/k,blob,size)
            require(result==baseline,"different fault location or machine state",k)
            records[k]=item|dict(product=digest)
        return dict(sources=[build.digest(p.read_bytes()) for p in (BASE_SOURCE,SOURCE)],
                    records=records,per_image=len(baseline),lengths=list(SIZES))
