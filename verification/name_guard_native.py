"""Use the linked guard and two table sizes in the real short-key signal fixture."""
from io import BytesIO
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from benchmarks import name_chain as chain,name_minimum,name_parent,name_short
from patcher import build,name_guard as product
from .root_flow import require


HOST=name_short.HOST
SITES={"resolved":HOST,"original":product.PLT,"binding":product.SLOT,"hot":product.ENTRY}
CPP=chain.HERE/"name_chain.cpp"


def sections(folder,stock,image,d):
    """An actual six-byte PLT transfer, a fixture-local slot and the checked short body."""
    real=name_minimum.body()
    require(stock[product.PLT:product.PLT+16]==image[product.PLT:product.PLT+16],"PLT")
    parts=dict(resolved=real,original=stock[product.PLT:product.PLT+6],binding=HOST.to_bytes(8,"little"),
               hot=image[product.ENTRY:d["stop"]])
    source=[]
    for k,b in parts.items():
        (folder/(k+".bin")).write_bytes(b)
        flags="aw" if k=="binding" else "ax"
        source.append(f'.section .{k},"{flags}",@progbits\n.incbin "{k}.bin"')
    return source,parts


def verify(elf,parts):
    for key,expected in parts.items():
        sec=elf.get_section_by_name("."+key)
        require(sec["sh_addr"]==SITES[key] and sec.data()==expected and
                sec["sh_flags"]==(3 if key=="binding" else 6) and
                any(s["p_type"]=="PT_LOAD" and s["p_flags"]==(6 if key=="binding" else 5) and
                    s.section_in_segment(sec) for s in elf.iter_segments()),"wrong mapping",key)


def flags():
    return [f"-Wl,--section-start=.{k}={pc:#x}" for k,pc in SITES.items()]


def replace(s,before,after,number=1):
    require(s.count(before)==number,"unexpected fixture edits",before,s.count(before))
    return s.replace(before,after)


def fixture(case,stock,image,d,large):
    """Start another 32 positions into the same traversal to cross the count guard."""
    case.mkdir(mode=0o700)
    source,parts=sections(case,stock,image,d)
    code=CPP.read_text()
    code=replace(code,"variant<5","variant<2",5)
    code=replace(code,"sums[5]","sums[2]")
    code=replace(code,"in_row && variant==4","in_row && false")
    if large:
        code=replace(code,"    xor %r12d,%r12d", """    add $32,%rbx
    sub $256,%r13
    mov $32,%r12d""")
        code=replace(code,"values[12]==W(expect)","values[12]==W(expect)+32")
    (case/"observe.cpp").write_text(code)
    loc=d["symbols"]
    old=[HOST+i for i in (24,30,51,55)]+[0x1076200,0x1076205,0x1076218]
    actual=[loc[k] for k in chain.SLOTS] if large else old
    lines="constexpr uintptr_t starts[]={"+str(product.PLT)+","+str(product.ENTRY)+"};\n"
    lines+="constexpr uintptr_t positions[][7]={\n"
    lines+="".join("{"+",".join(map(str,row))+"},\n" for row in (old,actual))+"};\n"
    (case/"positions.h").write_text(lines)
    loop=chain.changed(stock,chain.THUNK)[chain.START:chain.HIT]
    require(image[chain.START:product.CALL]==stock[chain.START:product.CALL] and
            image[chain.RETURN:chain.MISS]==stock[chain.RETURN:chain.MISS],"different parent")
    (case/"loop.bin").write_bytes(loop)
    source.append("""
.section .loop,"ax",@progbits
.globl first_item
first_item=.+48
.incbin "loop.bin"
ud2
.balign 16,0xcc
ud2
.section .transfer,"ax",@progbits
jmp *selected(%rip)
.section .note.GNU-stack,"",@progbits
""")
    (case/"observe.S").write_text("\n".join(source))
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-fno-pie","-no-pie",
                    "-Wl,--build-id=none",*flags(),f"-Wl,--section-start=.loop={chain.START:#x}",
                    f"-Wl,--section-start=.transfer={chain.THUNK:#x}","observe.cpp","observe.S","-o","observe"],
                   cwd=case,check=True)
    data=(case/"observe").read_bytes()
    elf=ELFFile(BytesIO(data))
    verify(elf,parts)
    require(elf.get_section_by_name(".loop").data().startswith(loop),"loop bytes")
    result=subprocess.check_output(["./observe"],cwd=case,text=True)
    old_row,new_row=[dict(zip(chain.FIELDS,map(int,line.split()),strict=True)) for line in result.splitlines()]
    require(old_row==new_row==dict(normal=18080,failed=2112,changed=2112,published=1056,next_fault=96,
            stack_diff=0,flags=0),"unexpected execution",old_row,new_row)
    return dict(counts=new_row,executable=build.digest(data),locations=actual)


def full(folder,stock,image,d,tag):
    """Compile the full parent from its original bytes, with the real static CALL."""
    folder.mkdir(mode=0o700)
    name_parent.inputs(folder)
    source,parts=sections(folder,stock,image,d)
    regions={}
    def add(label,pos,asm,attr="ax"):
        source.append(f'.section .data_{label},"{attr}",@progbits\n.global {label}\n{label}:\n{asm}\n')
        regions[label]=pos
    for label,(start,end) in name_parent.NATIVE.items():
        path=label+".bin"
        (folder/path).write_bytes(image[start:end])
        add(label,start,f'.incbin "{path}"')
    for pc,callee in name_parent.ADAPTERS.items():
        if pc!=product.PLT:
            add(f"adapter_{pc:x}",pc,f"jmp {callee}")
    add("label_prefix",0x389804c,'.asciz "'+"a"*21+'"',"a")
    add("lookup_db",0x4ac4f28,".quad 0","aw")
    add("null_object",0x4ac2f70,".quad 0","aw")
    add("keys",0x4ae9480,".quad key_array\n.long 4,4\n.quad 0\n.byte 1\nkey_array: .byte 0,1,2,3","aw")
    source.append('.section .note.GNU-stack,"",@progbits')
    (folder/"linked.S").write_text("\n".join(source))
    args=[f"-Wl,--section-start=.data_{key}={val:#x}" for key,val in regions.items()]
    subprocess.run(["gcc","-c","linked.S","-o","linked.o"],cwd=folder,check=True)
    subprocess.run(["g++","-std=c++20","-O2","-fno-pie","-no-pie","-Wall","-Wextra","-Werror","-I.",
                    "-Wl,--build-id=none",*flags(),*args,name_parent.HERE/"name_parent.cpp","linked.o",
                    "-o","parent"],cwd=folder,check=True)
    data=(folder/"parent").read_bytes()
    elf=ELFFile(BytesIO(data))
    verify(elf,parts)
    for key,at in regions.items():
        sec=elf.get_section_by_name(".data_"+key)
        require(sec["sh_addr"]==at,"section moved",key)
        if key in name_parent.NATIVE:
            lo,hi=name_parent.NATIVE[key]
            require(sec.data()==image[lo:hi],"machine bytes")
    name_minimum.checked(folder,"parent")
    fields=[".text",".rodata",".original",".binding",".resolved",
            *(".data_"+k for k in regions if k!="lookup")]
    return dict(executable=build.digest(data),image=build.digest(image),
                code=build.digest(elf.get_section_by_name(".data_lookup").data()),
                input=name_parent.digest(folder/"shapes.inc"),
                common={k:build.digest(elf.get_section_by_name(k).data()) for k in fields},
                gate=build.digest(parts["hot"]))
