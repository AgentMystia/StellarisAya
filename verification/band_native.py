"""Run every integer in the certified interval through the real root instructions."""
from io import BytesIO
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,band_roots,build,inplace
from . import band_math as math
from .root_flow import LOOPS,require
from .mutation_refinement_roots import rx


CPP=Path(__file__).with_name("band_exhaustive.cpp").resolve()
ORIGIN=0x1c2b000
TAIL=build.CODE&-4096
RECEIVE=bytes.fromhex("49 89 30 49 89 40 08 49 89 50 10 9c 41 8f 40 18 4c 89 c0 5b c3")


def fixture(folder,path,identity,width,*,cpp=CPP,inputs=math.WIDTH):
    """R8 holds the result pointer. Its preservation is checked by the loop proof."""
    path=path.resolve(strict=True)
    image=path.read_bytes()
    require(build.digest(image)==identity and bool(width)==(identity!=ORIGINAL),"wrong native product")
    obj=ELFFile(BytesIO(image))
    folder.mkdir(mode=0o700)
    pieces={}
    joins={}
    asm=[".intel_syntax noprefix",".text",".globl _start,root_a,root_b,root_c",
         "_start:","call run","mov edi,eax","mov eax,60","syscall","ud2"]
    for site in LOOPS:
        # System V returns this four-word object in caller storage.
        asm.extend([".p2align 5",site+":","push rbx","mov r8,rdi","mov rdi,rsi",
                    "mov rcx,rdi","jmp gate_"+site])

    def copy(lo,hi,base):
        require(lo<hi and lo not in pieces,"empty native region")
        rx(obj,lo,hi)
        pieces[lo]=image[lo:hi]
        asm.extend([f".org {lo-base},0xcc",f'.incbin "{path}",{lo},{hi-lo}'])

    asm.append('.section .coords,"ax",@progbits')
    for site,(_,a,small,_,_,end) in sorted(LOOPS.items(),key=lambda kv:kv[1][1]):
        asm.extend([f".org {a-ORIGIN},0xcc","gate_"+site+":"])
        if site=="root_b":
            copy(a,inplace.ROOTS[site][2],ORIGIN)
            copy(small,end,ORIGIN)
        else:
            copy(a,end,ORIGIN)
        # No instruction changes an arithmetic flag before PUSHFQ.
        joins[site]=end
        asm.extend(["mov [r8],rsi","mov [r8+8],rax","mov [r8+16],rdx","pushfq",
                    "pop qword ptr [r8+24]","mov rax,r8","pop rbx","ret"])
    if width:
        asm.append('.section .band,"ax",@progbits')
        copy(build.CODE,build.CODE+width,TAIL)
    asm.append('.section .note.GNU-stack,"",@progbits')
    ld=f"""
    ENTRY(_start)
    PHDRS {{
        code PT_LOAD FLAGS(5);
        {"band PT_LOAD FLAGS(5);" if width else ""}
        host PT_LOAD FLAGS(5);
        stack PT_GNU_STACK FLAGS(6);
    }}
    SECTIONS {{
        .coords {ORIGIN:#x} : {{ *(.coords) }} :code
        {".band %s : { *(.band) } :band" % hex(TAIL) if width else ""}
        .runner 0x6000000 : {{ *(.text*) *(.rodata*) }} :host
        /DISCARD/ : {{ *(.comment) *(.eh_frame*) *(.note*) }}
    }}
    """
    (folder/"loops.S").write_text("\n".join(asm)+"\n")
    (folder/"layout.ld").write_text(ld)
    subprocess.run(["gcc","-c","loops.S","-o","loops.o"],cwd=folder,check=True)
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-ffreestanding",
                    "-fno-pic","-fno-stack-protector","-fno-exceptions","-fno-rtti","-c",cpp,
                    "-o","runner.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-T","layout.ld","loops.o","runner.o","-o","full"],
                   cwd=folder,check=True)
    binary=(folder/"full").read_bytes()
    fixture=ELFFile(BytesIO(binary))
    require(fixture["e_entry"]==0x6000000 and
            all(s["p_flags"]==5 for s in fixture.iter_segments() if s["p_type"]=="PT_LOAD"),
            "unexpected fixture layout")
    for addr,chunk in {**pieces,**dict.fromkeys(joins.values(),RECEIVE)}.items():
        at,=fixture.address_offsets(addr,len(chunk))
        require(binary[at:at+len(chunk)]==chunk,"wrong native instructions",hex(addr))
    result=subprocess.run([folder/"full"],cwd=folder,timeout=180,check=False)
    require(result.returncode==0,"native interval failure",identity,result.returncode)
    return dict(source=identity,program=build.digest(binary),runner=build.digest((folder/"runner.o").read_bytes()),
                sites={key:dict(exit=hex(pc),inputs=inputs) for key,pc in joins.items()},
                code_bytes=sum(map(len,pieces.values())),exit=result.returncode)


def verify(folder,stock,product,*,identity=band_roots.EXPECTED,width=1323):
    require(math.LO==99950**2 and math.HI==100550**2,"different input bounds")
    a=fixture(folder/"stock-all",stock,ORIGINAL,0)
    b=fixture(folder/"band-all",product,identity,width)
    require(a["runner"]==b["runner"] and a["sites"]==b["sites"] and
            b["code_bytes"]-a["code_bytes"]==width,"different native checker")
    return dict(source=build.digest(CPP.read_bytes()),stock=a,trial=b,
                calls=math.WIDTH*len(LOOPS)*2,flags_mask=0x8d5)
