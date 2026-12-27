"""Classify the real source operands and link complete callers into local test programs."""
from argparse import ArgumentParser
from collections import Counter,defaultdict
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack,pack,pack_into,unpack_from
import subprocess

from capstone import CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile

from . import fixed_coordinate as fixed
from .fixed_coordinate import START,END,DIS,require,unwind,ORIGINAL,build
from .fixed_coordinate_native import CERTIFICATE


ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"benchmarks/fixed_parent.cpp"
CONSTANTS={0x3af75e0:0,0x3af76b8:100000}
VARIABLES={0x4ac3128:"fleet_db",0x4ac3130:"empty_fleet",0x4ac32c8:"empty_country",
           0x4ace2d0:"country_db",0x4acfc28:"target_db",0x4ac36a8:"empty_target",0x4b0d300:"coefficient"}
PARENTS={
    "select_parent":(0x1769ae0,0x1769d4b),
    "clamp_parent":(0x1c40c70,0x1c40da3),
    "threshold_parent":(0x194d6d0,0x194d729),
    "total_parent":(0x1733260,0x173331b),
    "initial_parent":(0x126cc40,0x126cd08)}
GETTERS={"shelf_lookup":(0x1c75820,0x1c75839),"level_pointer":(0x1c6dbf0,0x1c6dc11)}
SITE={0x1769ca3,0x1c40d48,0x1c40d6f,0x194d6f0,0x17332bb,0x126cc54}
OBSERVE=0x3601000
ANSWERS={0x148c010:"context_value",0x1497280:"role",0x1a83580:"skip",0x1a7b400:"allowed",
         0x1a95930:"ready",0x1aaf2d0:"need_limit",0x1aab6a0:"response",0x1a7a500:"owner",
         0x1a7a510:"forbidden",0x14fb170:"forbidden",0x1371450:"forbidden",0x13dbb40:"forbidden",
         OBSERVE:"record_value"}


def frame(reader,table,base,start):
    f=reader._parse_entry_at(table[start]-base)
    require(start==f["initial_location"],"wrong frame")
    return start+f["address_range"]


def classify(stock):
    require(build.digest(stock)==ORIGINAL,"stock image")
    cert=json.loads(CERTIFICATE.read_bytes())
    require(cert["original"]==ORIGINAL and fixed.callers(stock)==cert["calls"],"unverified sites")
    elf=ELFFile(BytesIO(stock))
    table=dict(unwind.index(elf))
    base,reader=unwind._info(elf)
    section=elf.get_section_by_name(".rodata")
    first,last=section["sh_addr"],section["sh_addr"]+section.data_size
    require(first==section["sh_offset"] and not(section["sh_flags"]&1),"constant region")
    positions={at for sec in (".rela.plt",".rela.dyn") for at,_,_ in
               iter_unpack("<QQq",elf.get_section_by_name(sec).data())}
    regions=defaultdict(list)
    for k,p in cert["calls"]["edges"]:
        regions[int(k,16)].append(int(p,16))
    counts=Counter()
    constants=Counter()
    output={}
    for start,sites in sorted(regions.items()):
        stop=frame(reader,table,base,start)
        body=list(DIS.disasm(stock[start:stop],start))
        targets={op.operands[0].imm for op in body if op.group(CS_GRP_JUMP) and op.operands[0].type==X86_OP_IMM}
        indices={op.address:j for j,op in enumerate(body)}
        calls={}
        for pc in sites:
            i=indices[pc]
            require(body[i].mnemonic=="call" and body[i].op_str==hex(START),"site")
            kind="other"
            rec={}
            # Only cross an adjacent setup of the first argument. Record any
            # local jump bypass as ambiguous, even if it never occurs.
            for j in (i-1,i-2):
                if j<0:
                    break
                op=body[j]
                if op.mnemonic=="lea" and op.op_str.startswith("rsi, "):
                    arg=op.operands[1]
                    require(arg.type==X86_OP_MEM,"address form")
                    rec["at"]=hex(op.address)
                    if any(o.address in targets for o in body[j+1:i+1]):
                        kind="alternate"
                    elif arg.mem.base==X86_REG_RIP:
                        dest=op.address+op.size+arg.mem.disp
                        kind="rip"
                        rec["address"]=hex(dest)
                        if first<=dest and dest+8<=last and positions.isdisjoint(range(dest-7,dest+8)):
                            seg,=[p for p in elf.iter_segments() if p["p_type"]=="PT_LOAD" and p["p_vaddr"]<=dest
                                  and dest+8<=p["p_vaddr"]+p["p_filesz"]]
                            require(not seg["p_flags"]&2,"writable source")
                            kind="readonly"
                            rec["value"]=unpack_from("<q",stock,dest)[0]
                            constants[rec["value"]]+=1
                    elif op.reg_name(arg.mem.base) in ("rbp","rsp"):
                        kind="stack_register"
                    else:
                        kind="address"
                    break
                if not(op.mnemonic in ("mov","lea") and op.operands[0].type==X86_OP_REG and
                       op.reg_name(op.operands[0].reg)=="rdi"):
                    break
            counts[kind]+=1
            calls[hex(pc)]=dict(kind=kind,**rec)
        output[hex(start)]=dict(end=hex(stop),calls=calls)
    require(counts.total()==242 and len(output)==109,"call counts")
    return dict(calls=output,counts=dict(counts),constants={str(k):v for k,v in constants.items()})


def ranges(stock):
    require(build.digest(stock)==ORIGINAL,"source identity")
    elf=ELFFile(BytesIO(stock))
    index=dict(unwind.index(elf))
    base,reader=unwind._info(elf)
    known={lo for lo,hi in GETTERS.values()}|set(ANSWERS)|{START}
    calls=set()
    pages={}
    for name,(lo,hi) in (PARENTS|GETTERS).items():
        require(frame(reader,index,base,lo)==hi,"function end",name)
        ops=list(DIS.disasm(stock[lo:hi],lo))
        require(sum(op.size for op in ops)==hi-lo,"partial code")
        immediate,virtual,refs=[],[],[]
        for op in ops:
            for arg in op.operands:
                if arg.type==X86_OP_MEM and arg.mem.base==X86_REG_RIP:
                    addr=op.address+op.size+arg.mem.disp
                    require(addr in VARIABLES or addr in CONSTANTS,"unbound data",name,hex(addr))
                    refs.append(hex(addr))
            if not (op.group(CS_GRP_CALL) or op.group(CS_GRP_JUMP)):
                continue
            arg=op.operands[0]
            if arg.type==X86_OP_IMM:
                if lo<=arg.imm<hi:
                    continue
                require(arg.imm in known,"unbound edge",name,hex(arg.imm))
                immediate.append([hex(op.address),hex(arg.imm)])
                if arg.imm==START:
                    calls.add(op.address)
            else:
                require((op.address,op.op_str) in {(0x1c40cd9,"qword ptr [rax + 0x40]"),
                        (0x1c75827,"qword ptr [rax + 0x18]")},"unbound indirect edge",name)
                virtual.append(hex(op.address))
        pages[name]=dict(begin=hex(lo),end=hex(hi),sha256=build.digest(stock[lo:hi]),immediate=immediate,
                         virtual=virtual,data=refs)
    require(calls==SITE,"wrong calls")
    return pages


def stitch(folder,stock,key):
    require(key in ("O","X") and build.digest(stock)==ORIGINAL,"unregistered binary")
    code=fixed.segment(stock,key)
    require(fixed.validate(code,key).items()<=json.loads(
        CERTIFICATE.read_bytes())["programs"][key].items(),"unknown conversion")
    folder.mkdir()
    (folder/"driver.cpp").write_bytes(SOURCE.read_bytes())
    sections=defaultdict(list)
    payload={}
    def add(name,addr,data,attr="ax"):
        require(data and (addr&-4096)==((addr+len(data)-1)&-4096),"cross-page definition",name)
        filename=f"{addr:x}.bin"
        (folder/filename).write_bytes(data)
        payload[addr]=data
        label=f".globl {name}\n{name}:\n" if name else ""
        sections[addr&-4096].append((addr,attr,label+f'.incbin "{filename}"'))
    for name,(lo,hi) in (PARENTS|GETTERS).items():
        add(name,lo,stock[lo:hi])
    add("fixed_value",START,code)
    for pos,value in CONSTANTS.items():
        require(unpack_from("<q",stock,pos)[0]==value,"constant")
        add("",pos,stock[pos:pos+8],"a")
    for pos,name in VARIABLES.items():
        add(name,pos,b"\0"*8,"aw")
    for addr,target in ANSWERS.items():
        sections[addr&-4096].append((addr,"ax","jmp "+target))
    text=[".intel_syntax noprefix"]
    flags=[]
    for page,entries in sorted(sections.items()):
        attr,={a for _,a,_ in entries}
        title=f".guest_{page:x}"
        flags.append(f"-Wl,--section-start={title}={page:#x}")
        text.append(f'.section {title},"{attr}",@progbits')
        for addr,_,lines in sorted(entries):
            text.extend([f".org {addr-page},0xcc",lines])
    text.append('.section .note.GNU-stack,"",@progbits')
    (folder/"site.S").write_text("\n".join(text)+"\n")
    for args in (["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-c","driver.cpp","-o","driver.o"],
                 ["gcc","-c","site.S","-o","site.o"],
                 ["g++","-no-pie","-Wl,--build-id=none",*flags,"driver.o","site.o","-o","trial"]):
        subprocess.run(args,cwd=folder,check=True)
    compiled=(folder/"trial").read_bytes()
    elf=ELFFile(BytesIO(compiled))
    for pc,expected in payload.items():
        start,=elf.address_offsets(pc,len(expected))
        require(compiled[start:start+len(expected)]==expected,"bad payload",hex(pc))
        seg,=[s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and s["p_vaddr"]<=pc<
              s["p_vaddr"]+s["p_filesz"]]
        require(seg["p_flags"]==(6 if pc in VARIABLES else 4 if pc in CONSTANTS else 5),"access",hex(pc))
    symbols=elf.get_section_by_name(".symtab")
    for addr,target in ANSWERS.items():
        pos,=elf.address_offsets(addr,5)
        sym,=symbols.get_symbol_by_name(target)
        require(compiled[pos]==0xe9 and addr+5+unpack_from("<i",compiled,pos+1)[0]==sym["st_value"],
                "incorrect substitute",target)
    captured=bytearray(compiled)
    for pc in SITE:
        offset,=elf.address_offsets(pc,5)
        require(captured[offset:offset+5]==b"\xe8"+pack("<i",START-pc-5),"unexpected caller")
        pack_into("<i",captured,offset+1,OBSERVE-pc-5)
    def write(name,blob):
        dest=folder/name
        dest.write_bytes(blob)
        dest.chmod(0o700)
    write("watch",captured)
    slot,=elf.address_offsets(START,len(code))
    def outside(blob):
        return build.digest(blob[:slot]+blob[slot+len(code):])
    meta=dict(trial=build.digest(compiled),watch=build.digest(captured),outside=outside(compiled),
              other=outside(captured),function=build.digest(code))
    if key=="X":
        errors={}
        def control(name,addr,expected,wrong,reason):
            image=bytearray(captured)
            off,=elf.address_offsets(addr,len(wrong))
            require(image[off:off+len(wrong)]==expected and len(expected)==len(wrong),"wrong fault site")
            image[off:off+len(wrong)]=wrong
            write(name,image)
            proc=subprocess.run(["./"+name,"capture"],cwd=folder,capture_output=True,timeout=30)
            require(proc.returncode==9 and proc.stderr.decode().strip().endswith(reason),
                    "missed control",name,proc.returncode,proc.stderr[:120])
            errors[name]=proc.stderr.decode().strip()
        control("constant",0x3af75e0,pack("<q",0),pack("<q",100000),"source or site")
        control("stale",0x1733305,b"\x75\x99",b"\x90\x90","source or site")
        _,_,negative=fixed.mutants(code,key)[1]
        control("sign",START,code,negative,"conversion result")
        meta["controls"]=errors
    return meta


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    args=cli.parse_args()
    data=args.stock.read_bytes()
    print(json.dumps(classify(data)|dict(segments=ranges(data)),sort_keys=True,indent=1))
