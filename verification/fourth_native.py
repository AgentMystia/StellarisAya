"""Execute the actual D instructions on each of 120,300,000 successive inputs."""
from io import BytesIO
from pathlib import Path
from struct import iter_unpack
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL,build,fourth_root as product
from . import band_math as m,band_native as native,tangent_faults as traps
from .fourth_paths import SITE
from .root_flow import require


CPP=Path(__file__).with_name("fourth_exhaustive.cpp").resolve()


def exceptions(folder,stock,trial,*,config=product):
    values=traps.witnesses()
    source=CPP.with_name("tangent_roots_native.c").read_text()
    require(source.count("i < 3;")==1 and source.count("{root_a,root_b,root_c}")==1,"fault driver")
    source=source.replace("{root_a,root_b,root_c}","{root_a}").replace("i < 3;","i < 1;")
    folder.mkdir()
    (folder/"fault.c").write_text(source)
    reference=None
    for path,identity in ((stock,ORIGINAL),(trial,config.PRODUCT)):
        image=path.read_bytes()
        require(build.digest(image)==identity,"different trapping program")
        asm=[".text",".global root_a,recover","root_a:",
             "push %rbp","push %rbx","push %r12","push %r13","push %r14","push %r15",
             "mov %rsp,expected_rsp(%rip)","push %rsi","popfq","mov %rdi,%rcx","mov $11,%ebx","mov $12,%ebp",
             *(f"mov ${i+5},%r{i}d" for i in range(8,16)),"jmp start_d",
             "recover:","pop %r15","pop %r14","pop %r13","pop %r12","pop %rbx","pop %rbp","ret"]
        args=[]
        regions={}
        for name,a,b in (("coord",SITE[1],SITE[-1]),("aux",build.CODE,build.CODE+config.PLAN.width)):
            # An in-place trial has no out-of-line instructions.
            if name=="aux" and (identity==ORIGINAL or a==b):
                continue
            args.append(f"-Wl,--section-start=.{name}={a&-4096:#x}")
            asm.extend([f'.section .{name},"ax",@progbits',f".org {a%4096},0xcc"])
            if name=="coord":
                asm.append("start_d:")
            asm.append(f'.incbin "{path.resolve()}",{a},{b-a}')
            regions[a]=image[a:b]
        asm.append('.section .note.GNU-stack,"",@progbits')
        (folder/"fault.S").write_text("\n".join(asm)+"\n")
        subprocess.run(["gcc","-O2","-Werror","-Wall","-Wextra","-no-pie","-Wl,--build-id=none",
                        *args,"fault.c","fault.S","-o","fault"],cwd=folder,check=True)
        program=(folder/"fault").read_bytes()
        elf=ELFFile(BytesIO(program))
        for a,body in regions.items():
            offset,=elf.address_offsets(a,len(body))
            require(program[offset:offset+len(body)]==body,"different native fault bytes")
        observed=subprocess.check_output(["./fault"],cwd=folder,input=traps.bench.packed(values),timeout=30)
        if reference is None:
            reference=observed
        require(observed==reference,"different fourth-site fault")
    rows=list(iter_unpack("<22Q",reference))
    require(len(rows)==2*len(values),"fault count")
    for j,row in enumerate(rows):
        n=values[j//2]
        expected=(n,11,n,2**64-1,0,n,12,*range(13,21),SITE[3]+5)
        bits=((n>>31)&1)|(int(((n>>32)&255).bit_count()%2==0)<<2)
        require(row[:16]==expected and row[16]&0xc5==bits and row[17:19]==(0,0)
                and row[20:]==(SITE[3]+5,1),"stock signal")
    return dict(values=len(values),per_program=len(rows),output=build.digest(reference),pc=hex(SITE[3]+5))


def verify(folder,stock,trial,*,config=product):
    require(m.LO==99950**2 and m.HI==100550**2 and SITE[0]=="rdi","interval ABI")
    # Use the existing RDI capture wrapper. The only entry and join in
    # both binaries are D's, regardless of the wrapper's link symbol.
    with patch.object(native,"LOOPS",dict(root_a=SITE)):
        a=native.fixture(folder/"d-stock",stock,ORIGINAL,0,cpp=CPP)
        b=native.fixture(folder/"d-candidate",trial,config.PRODUCT,config.PLAN.width,cpp=CPP)
    for data in (a,b):
        require(data["sites"]=={"root_a":dict(inputs=m.WIDTH,exit=hex(SITE[-1]))},"binding")
        data["sites"]={"root_d":data["sites"]["root_a"]|dict(entry=hex(SITE[1]))}
    require(a["runner"]==b["runner"] and b["code_bytes"]==a["code_bytes"]+config.PLAN.width,
            "different checks")
    return dict(program=build.digest(CPP.read_bytes()),stock=a,trial=b,inputs=m.WIDTH,calls=2*m.WIDTH,
                flags_mask=0x8d5)
