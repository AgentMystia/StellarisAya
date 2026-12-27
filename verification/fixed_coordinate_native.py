"""Build three independent same-address native functions and check their Linux records."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack,unpack
import subprocess

from elftools.elf.elffile import ELFFile

from . import fixed_coordinate as fixed
from .fixed_coordinate import require,build,KEYS,START,STORE,END

SOURCE=Path(__file__).with_name("fixed_coordinate.cpp")
CERTIFICATE=SOURCE.parents[1]/"evidence/fixed-coordinate.json"
TABLE=0x6110000
REGS="rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags error trap segs addr kind".split()
WRAPPER="""
.intel_syntax noprefix
.text
.globl execute,returned
execute:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    lea rax,[rsp-8]
    mov [rip+expected_rsp],rax
    push rdx
    popfq
    mov eax,1
    mov ebx,2
    mov ecx,3
    mov edx,4
    mov ebp,7
    mov r8d,8
    mov r9d,9
    mov r10d,10
    mov r11d,11
    mov r12d,12
    mov r13d,13
    mov r14d,14
    mov r15d,15
    call fixed_value
returned:
    mov [rip+after],rax
    mov [rip+after+8],rcx
    mov [rip+after+16],rdx
    mov [rip+after+24],rsi
    mov [rip+after+32],r8
    mov [rip+after+40],rdi
    pushfq
    pop rax
    cld
    mov [rip+after+48],rax
    mov [rip+after+56],rsp
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
"""


def assemble(folder,code,source,wrapper=WRAPPER,name="probe",flags=()):
    folder.mkdir()
    (folder/"driver.cpp").write_bytes(source)
    (folder/"function.bin").write_bytes(code)
    text=wrapper+f"""
.section .function_code,"ax",@progbits
.org {START%4096},0xcc
.globl fixed_value
fixed_value:
.incbin "function.bin"
.section .note.GNU-stack,"",@progbits
"""
    (folder/"site.S").write_text(text)
    for args in (["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2",*flags,
                  "-c","driver.cpp","-o","driver.o"],
                 ["gcc","-c","site.S","-o","site.o"],
                 ["g++","-no-pie","-Wl,--build-id=none",f"-Wl,--section-start=.test_table={TABLE:#x}",
                  f"-Wl,--section-start=.function_code={START&-4096:#x}","driver.o","site.o","-o",name]):
        subprocess.run(args,check=True,cwd=folder)
    raw=(folder/name).read_bytes()
    elf=ELFFile(BytesIO(raw))
    base,=elf.address_offsets(START,END-START)
    sym,=elf.get_section_by_name(".symtab").get_symbol_by_name("fixed_value")
    require(sym["st_value"]==START and raw[base:base+END-START]==code,"different function")
    return dict(program=build.digest(raw),outside=build.digest(raw[:base]+raw[base+END-START:]))


def cases():
    limit=fixed.LIMIT*fixed.SCALE
    edges=[fixed.MIN,fixed.MIN+1,-limit,-100004,-100001,-100000,-99999,-3125,-4,-1,
           0,1,4,3125,99999,100000,100001,100004,limit,fixed.MAX-1,fixed.MAX]
    for x in edges:
        for flags in (0x202,0xad7,0x602,0xed7):
            for tail in range(8):
                for mode in range(4):
                    yield x,flags,mode,tail


def check(row,case):
    x,flags,mode,tail=case
    require(tuple(row[:4])==(x&fixed.MASK,flags,mode,tail),"fault order")
    g=dict(zip(REGS,row[4:],strict=True))
    store=mode>=2
    edge=TABLE+4096-tail
    src=TABLE+128 if mode==2 else edge
    dst=TABLE+128 if mode==0 else edge
    expected={r:i+1 for i,r in enumerate(REGS[:15])}
    expected.update(rsi=src,rdi=dst,rip=STORE if store else START,eflags=flags|0x10000,
                    trap=14,addr=TABLE+4096,kind=2)
    if store:
        state=fixed.values(x)
        expected.update(state)
        expected["eflags"]|=0x10000|(flags&~0x8d5)
    require(all(g[k]==n for k,n in expected.items()) and bool(g["error"]&2)==store,
            "signal context",case,{k:(g[k],n) for k,n in expected.items() if g[k]!=n})


def analyze(out):
    rows=iter_unpack("<26Q",out[:-32])
    normal,overlap,count,checksum=unpack("<4Q",out[-32:])
    visits=0
    for row,case in zip(rows,cases(),strict=True):
        check(row,case)
        visits+=1
    partial=(fixed.MAX%fixed.SCALE+1)+((-fixed.MIN)%fixed.SCALE+1)
    require(visits==count and normal==6*fixed.SCALE-1+partial+(1<<20)+count//4*17
            and overlap==count//4*15,"native coverage")
    return dict(normal=normal,overlap=overlap,faults=count,checksum=hex(checksum),
                observed=build.digest(out),faults_per_mode=count//4)


def controls(folder,program,key,reference,predictions):
    observations={}
    for name,x,wrong in fixed.mutants(program,key):
        path=folder/name
        meta=assemble(path,wrong,SOURCE.read_bytes(),flags=[f"-DOBSERVE_ONE={x}"])
        got=unpack("<26Q",subprocess.check_output(["./probe"],cwd=path))
        case=(x,0x202,2,5)
        require(got[:4]==(x&fixed.MASK,*case[1:]),"unexpected input")
        before=reference[case]
        changed={}
        for k,left,right in zip(REGS,before[4:],got[4:],strict=True):
            if left==right:
                continue
            if k=="eflags":
                require(not (left^right)&~0x8d5,"unexplained flag")
                left,right=left&0x8d5,right&0x8d5
            changed[k]=[left,right]
        require(changed and changed==predictions[name]["difference"],"native negative",changed)
        observations[name]=dict(program=meta["program"],difference=changed)
    return observations


def test(raw,folder):
    require(build.digest(raw)==fixed.ORIGINAL,"stock identity")
    cert=json.loads(CERTIFICATE.read_bytes())
    folder.mkdir(mode=0o700)
    result=dict(source=build.digest(SOURCE.read_bytes()),proof=build.digest(CERTIFICATE.read_bytes()),
                wrapper=build.digest(WRAPPER.encode()),programs={},controls={})
    reference=None
    for key in KEYS:
        code=fixed.segment(raw,key)
        body=fixed.validate(code,key)
        require(body.items()<=cert["programs"][key].items(),"unverified program")
        dst=folder/key
        meta=assemble(dst,code,SOURCE.read_bytes())
        out=subprocess.check_output(["./probe"],cwd=dst)
        checks=analyze(out)
        if reference is None:
            reference=out
            records=dict(zip(cases(),iter_unpack("<26Q",reference[:-32]),strict=True))
            result["checks"]=checks
            result["outside"]=meta["outside"]
        else:
            result["controls"][key]=controls(dst,code,key,records,cert["programs"][key]["controls"])
        require(reference==out and result["outside"]==meta["outside"],"different records or runner")
        result["programs"][key]=meta["program"]
        print(key,checks,flush=True)
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("folder",type=Path)
    args=parser.parse_args()
    output=test(args.stock.read_bytes(),args.folder)
    with (args.folder/"receipt.json").open("x") as f:
        print(json.dumps(output,sort_keys=True,indent=1),file=f)
