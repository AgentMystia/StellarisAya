"""Isolate the live ordered operand accesses from each route and build the complete parents."""
from io import BytesIO
from pathlib import Path
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from benchmarks import name_chain as chain,name_parent as parent,name_minimum as earlier
from patcher import build,name_entry as rewrite
from . import name_guard_native as first
from .root_flow import require


TASKS=parent.TASKS+("sixteen","seventeen","thirty_one","thirty_two","thirty_three",
                    "large_first","large_disabled")
RESULTS=parent.EXPECTED+((4,4),)*5+((0,1),(4,4))
SOURCE=parent.HERE/"name_parent.cpp"


def runner():
    """Extend only the input catalog, not the work or timing of the first twelve tasks."""
    s=SOURCE.read_text()
    s=first.replace(s,"constexpr unsigned tests=12;","constexpr unsigned tests=19;")
    s=first.replace(s,"    int wanted=-1;",r"""    if (id>=12 && id<17) {
        constexpr unsigned widths[]={16,17,31,32,33};
        count=widths[id-12];
    }
    int wanted=-1;""")
    s=first.replace(s,"if (id==1 || id==5 || id==8)","if (id==1 || id==5 || id==8 || id>=17)")
    s=first.replace(s,"if (id==7 || id==10)",r"""if (id>=17) {
            if (s==names[0]) s.back()='!';
            if (i==0 || (id==18 && i==4)) s=names[0];
        }
        if (id==7 || id==10 || (id>=12 && id<17))""")
    s=first.replace(s,"uint8_t(id==8 && !i)","uint8_t((id==8 || id==18) && !i)")
    s=first.replace(s,"(id!=8 || i!=0)","((id!=8 && id!=18) || i!=0)")
    s=first.replace(s,"(id>=5 && id<=10 && id!=7) ?","((id>=5 && id<=10 && id!=7) || (id>=12 && id<=17)) ?")
    return s


def check(folder,tag):
    raw=subprocess.check_output([folder/tag,"check"],text=True)
    data=[tuple(map(int,line.split())) for line in raw.splitlines()]
    require(data==[(i,*r) for i,r in enumerate(RESULTS)],"extended parent workload",tag,data)


def full(folder,stock,image,d,tag):
    # The generic linker accepts a runner file and the non-timing checker
    # through its two module parameters. All image bytes are still extracted.
    with patch.object(parent,"HERE",folder.parent),patch.object(earlier,"checked",check):
        return first.full(folder,stock,image,d,tag)


def signals(folder,stock,image,d):
    """Compare the ordinary and routed fetches within the same physical address space.

    Both start at the row boundary. This deliberately forces the H route
    for short fault arrays. The full programs test the actual thresholds.
    They share the post-return clamp, verified separately against stock.
    """
    folder.mkdir(mode=0o700)
    source,parts=first.sections(folder,stock,image,d)
    body=first.CPP.read_text()
    body=first.replace(body,"variant<5","variant<2",5)
    body=first.replace(body,"sums[5]","sums[2]")
    body=first.replace(body,"in_row && variant==4","in_row && false")
    code="""    xor %r12d,%r12d
    jmp *selected(%rip)"""
    if d["key"]=="D":
        code="""    add $16,%rbx
    sub $128,%r13
    mov $16,%r12d
    cmpq $0x1076200,selected(%rip)
    jne .Lroute
    cmp %r12,%rbx
    jmp *selected(%rip)
.Lroute:
    sub $1,%r12
    jmp *selected(%rip)"""
        body=first.replace(body,"values[12]==W(expect)","values[12]==W(expect)+16")
    body=first.replace(body,"    xor %r12d,%r12d\n    jmp first_item",code)
    (folder/"observe.cpp").write_text(body)
    pos=d["symbols"]
    first_row=[first.HOST+i for i in (24,30,51,55)]+[0x1076200,0x1076205,0x1076218]
    second=[pos[k] for k in chain.SLOTS]
    headers="constexpr uintptr_t starts[]={0x1076200,"+str(rewrite.START)+"};\n"
    headers+="constexpr uintptr_t positions[][7]={\n"
    headers+="".join("{"+",".join(map(str,v))+"},\n" for v in (first_row,second))+"};\n"
    (folder/"positions.h").write_text(headers)
    piece=image[rewrite.SITE:rewrite.END]
    (folder/"loop.bin").write_bytes(piece)
    source.append("""
.section .loop,"ax",@progbits
.incbin "loop.bin"
ud2
.fill 14,1,0xcc
ud2
.section .note.GNU-stack,"",@progbits
""")
    (folder/"observe.S").write_text("\n".join(source))
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie","-fno-pie",
                    "-Wl,--build-id=none",*first.flags(),f"-Wl,--section-start=.loop={rewrite.SITE:#x}",
                    "observe.cpp","observe.S","-o","observe"],cwd=folder,check=True)
    data=(folder/"observe").read_bytes()
    elf=ELFFile(BytesIO(data))
    first.verify(elf,parts)
    sec=elf.get_section_by_name(".loop")
    require(sec["sh_addr"]==rewrite.SITE and sec.data()[:len(piece)]==piece and
            sec.data()[len(piece):len(piece)+2]==sec.data()[-2:]==b"\x0f\x0b","signal loop layout")
    text=subprocess.check_output(["./observe"],cwd=folder,text=True)
    rows=[dict(zip(chain.FIELDS,map(int,line.split()),strict=True)) for line in text.splitlines()]
    expected=dict(normal=18080,failed=2112,changed=2112,published=1056,next_fault=96,stack_diff=0,flags=0)
    require(rows==[expected,expected],"operand observations")
    return dict(ordinary=first_row,trial=second,counts=expected,executable=build.digest(data))
