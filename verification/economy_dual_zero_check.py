"""Fresh tests for the Z and P gates. The B movement proof is a byte-checked dependency."""
from collections import Counter
from io import BytesIO
from pathlib import Path
from struct import Struct
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import build,page_scan,unwind
from . import economy_dual as d,economy_dual_zero as z,economy_dual_cases as cases
from . import inplace_closure,scan_refinement as scans
from .root_flow import require


SOURCE=Path(__file__).with_name("economy_dual_zero_native.cpp").resolve()
RECORD=Struct("<21Q")


def upstream(raw):
    original=d.upstream(raw)
    elf=ELFFile(BytesIO(raw))
    base,parser=unwind._info(elf)
    index=dict(unwind.index(elf))
    code,protected={},set()
    for name,(_,head,_,_,miss) in d.SITES.items():
        start=int(original["sites"][name]["caller"],16)
        frame=parser._parse_entry_at(index[start]-base)
        rules=unwind._state(frame,head)
        body=scans.instructions(raw,start,start+frame["address_range"])
        code.update({op.address:op for op in body})
        affected=[(miss-25,miss)]
        if name=="econ_resource":
            affected.append((head-12,head))
        for a,b in affected:
            require(all(unwind._state(frame,p)==rules for p in range(a,b)),"changed frame rules")
            require(not any(a<=q<b for q,_ in inplace_closure.landings(raw,frame)),"exceptional entrance")
            protected.update(op.address for op in body if a<=op.address<b)
    original["gates"]=scans.direct(raw,elf,code,protected,set())
    return original


def extent(name,parts):
    _,head,_,_,miss=page_scan.SITES[name]
    if name not in d.SITES:
        return head,None
    return d.BRANCH[name]-2,miss+10


def compare_binary(program,raw,parts):
    binary=program.read_bytes()
    elf=ELFFile(BytesIO(binary))
    for name in d.SITES:
        a,b=extent(name,parts)
        spans={a:raw[a:b]}
        if parts:
            patch=parts[name]
            spans={a:patch.projection(raw,a,b),patch.start:patch.body}
        for pc,required in spans.items():
            pos,=elf.address_offsets(pc,len(required))
            require(binary[pos:pos+len(required)]==required and
                    any(g["p_type"]=="PT_LOAD" and g["p_flags"]==5 and g["p_vaddr"]<=pc and
                        pc+len(required)<=g["p_vaddr"]+g["p_filesz"] for g in elf.iter_segments()),
                    "wrong protected code or mapping",name,hex(pc))
    return build.digest(binary)


def probes(root,raw,parts,scratch):
    """The original signal workload plus the gates of the actual complete parent."""
    root.mkdir(mode=0o700)
    amounts=scratch is None
    source=SOURCE if amounts else cases.native.SOURCE
    options=["-Wl,--section-start=.test_amount=0x3af7000" if amounts else
             "-Wl,--section-start=.test_table=0x6110000"]
    asm=[".intel_syntax noprefix",".text"]
    sites=d.SITES if amounts else page_scan.SITES
    for name,(_,head,_,_,miss) in sites.items():
        kind=name.removeprefix("econ_")
        if amounts:
            for label,which in ((f"empty_{kind}",d.BRANCH[name]-2),(f"amount_{kind}",miss-25)):
                asm.extend([f".global {label}",label+":","mov [rip+parent_rsp],rsp","push rdx","popfq",
                            "mov rax,rdi","mov rcx,rsi","mov ebx,12","mov edx,14","mov esi,15",
                            "mov edi,16","mov ebp,17",*(f"mov r{i}d,{i+11}" for i in range(8,16)),
                            f"jmp site_{name}+{which-(d.BRANCH[name]-2)}"])
        else:
            asm.extend([f".global {name}",name+":","mov [rip+expected_rsp],rsp","push rcx","popfq",
                        "mov rcx,rdx","mov rdx,rsi","mov rsi,rdi"])
            asm.extend(["mov rdi,rdx","mov edx,14"] if name=="econ_resource" else ["mov edi,14"])
            asm.extend([f"mov eax,{scratch}","mov ebx,12","mov ebp,0xb471fad3",
                        *(f"mov r{i}d,{i+11}" for i in range(8,16)),f"jmp site_{name}+{head-extent(name,parts)[0]}"])
    for name,(_,head,_,_,_) in sites.items():
        start,end=extent(name,parts)
        if end is None:
            end=cases.countdown.original(raw,name)[2]
        payload=parts[name].projection(raw,start,end) if name in parts else raw[start:end]
        (root/f"{name}.bin").write_bytes(payload)
        page=head&-4096
        options.append(f"-Wl,--section-start=.query_{name}={page:#x}")
        asm.extend([f'.section .query_{name},"ax",@progbits',f".org {start-page},0xcc",
                    f"site_{name}:",f'.incbin "{name}.bin"'])
        if amounts:
            asm.extend([f".org {z.NEGATIVE[name]-page},0xcc","ud2"])
    if parts:
        asm.append(d.extra_asm(root,parts))
        options.append(f"-Wl,--section-start=.dual={d.AT['econ_category']&-4096:#x}")
    asm.append('.section .note.GNU-stack,"",@progbits')
    (root/"probe.S").write_text("\n".join(asm)+"\n")
    subprocess.run(["gcc","-c","probe.S","-o","probe.o"],cwd=root,check=True)
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                    "-Wl,--build-id=none",*options,source,"probe.o","-o","check"],cwd=root,check=True)
    digest=compare_binary(root/"check",raw,parts)
    data=subprocess.check_output([root/"check"],timeout=20)
    counts=Counter()
    if amounts:
        for fields in RECORD.iter_unpack(data):
            counts[hex(fields[15])]+=1
        require(counts=={"0xde0aa9":78,"0xde1af9":78,"0xde0dc4":32,"0xde1e10":32,
                         "0xde0af6":72,"0xde1b43":72},"incomplete amount probes",counts)
    else:
        rows=list(cases.native.RECORD.iter_unpack(data))
        if not parts and scratch==11:
            cases.native.compare(rows,rows)
        for row,(site,*_) in zip(rows,cases.native.cases(),strict=True):
            require(row[0]==scratch and row[15]==page_scan.SITES[site][1],"unexpected native query PC")
            counts[site]+=1
    return data,dict(sha256=digest,signals=build.digest(data),counts=counts)


def verify(folder,raw,base,variants):
    result=dict(original=build.digest(raw),upstream=upstream(raw),proof=build.digest(z.PRIOR.read_bytes()),
                prior=build.digest(z.HISTORY.read_bytes()),entries={},signals={})
    for key,parts in variants.items():
        out=result["entries"][key]=dict(layout=d.manifest(parts),checks={})
        for name,piece in parts.items():
            item=out["checks"][name]=dict(front=z.front(raw,piece,base[name]),
                                            amount=z.arithmetic(raw,piece),cases=z.amount_cases(raw,parts,name),
                                            scans=cases.vectors(raw,parts,name),negative=cases.negatives(raw,parts,name))
            print(key,name,len(piece.body),dict(item["scans"]["totals"]),flush=True)
    for mode in (0,11,None):
        group=result["signals"][str(mode)]={}
        for key,parts in ({"O":{}}|variants).items():
            data,group[key]=probes(folder/f"signals-{key}-{mode}",raw,parts,mode)
            if key=="O":
                expected=data
            require(data==expected,"changed guard-page state",key,mode)
    return result
