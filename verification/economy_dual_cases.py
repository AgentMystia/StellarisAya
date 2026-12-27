"""Independent native fault records and scalar-reference differential tests."""
from collections import Counter
from random import Random
from struct import pack
import subprocess

import unicorn as uc

from patcher import build, page_scan
from . import blocks, countdown, economy_dual as d, page_scan_cases as cases
from . import page_scan_native as native, scan_interference, serial_vectors
from .root_flow import require


MASK = (1 << 64)-1
LENGTHS = (*range(1,35), 63,64,65,80,96,108,127,128,129,210,211,212,213,337,1025)


def machine(raw, parts=None):
    guest = serial_vectors.guest(raw, d.SITES)
    for segment in (parts or {}).values():
        for addr, data in segment.changes.items():
            guest.uc.mem_write(blocks.B+addr,data)
        guest.uc.mem_write(blocks.B+segment.start,segment.body)
    return guest


def observe(guest, name, ptr, contents, q, e, scratch=0, *, cut=None):
    guest.configure(name)
    if cut is not None:
        guest.enter = blocks.B+cut
    regs = blocks.registers(Random(27144646+len(contents)))
    regs.update(rax=scratch, rsi=(ptr-q)&MASK, rbp=0xb471fad3, rcx=e,
                **{d.CUR[name]:q})
    regs["eflags"] |= 0x8d5
    stop, events, _ = serial_vectors.run(guest,regs,ptr,contents)
    require(all(k in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for k,_,_ in events), "unexpected write")
    return stop, events, {k:guest.uc.reg_read(r) for k,r in blocks.REG.items()}


def dispatch(raw, parts, name):
    start = d.BRANCH[name]-5
    head = parts[name].head
    seq = d.decode(raw[start:head],start)
    src = seq[0].operands[1].mem
    base = seq[0].reg_name(src.base)
    require(src.disp == 0x1c and not src.index and seq[0].mnemonic == "mov", "count field")
    oracle, other = machine(raw), machine(raw,parts)
    ptr = blocks.HEAP+0x80
    for g in (oracle, other):
        g.configure(name)
        g.enter = blocks.B+start
        # Additionally stop on the original zero-amount load, before it can fault.
        g.uc.ctl_set_exits([*g.exits,blocks.B+head+25])
        g.exits = [*g.exits,blocks.B+head+25]
    outcome = Counter()
    for n in (0,0xffffffff,0x80000000,1,2,15,31,32,33,64,108,211,337,0x7fffffff):
        for name_hit in (False,True):
            huge = n==0x7fffffff
            length = n if n<400 else 3
            begin = blocks.END-4*length
            target = 0xb471fad3
            values = bytes(4*(length-1))+pack("<I",target if name_hit else 0) if length else b""
            state = blocks.registers(Random(n))
            state.update(rbp=target)
            state[base] = ptr
            results = []
            for g in (oracle,other):
                g.uc.mem_write(ptr+16,pack("<QII",begin,0,n))
                end, trace, _ = serial_vectors.run(g,state,begin,values)
                results.append((end,trace,[g.uc.reg_read(r) for r in blocks.REG.values()]))
            require(results[0] == results[1], "count route", name,n,name_hit)
            empty = not 0 < n < 1 << 31
            expected = head+25 if empty else d.SITES[name][3] if name_hit else None if huge else d.SITES[name][4]
            require(end == expected, "count exit",name,n,end)
            outcome["empty" if empty else "nonempty"] += 1
    return outcome


def vectors(raw, parts, name):
    stock, new = machine(raw), machine(raw, parts)
    head, hit, miss = parts[name].head, *d.SITES[name][3:]
    spec = countdown.original(raw,name)[1]
    key, match, other = cases.values(spec)
    totals = Counter()
    for n in LENGTHS:
        for j in sorted(set((-1,0,1,2,n//2, n-1, n-2))):
            if j >= n or j < -1:
                continue
            keys = [other]*n
            if j >= 0:
                keys[j] = keys[-1] = match
            values = b"".join(keys)
            for where,q,rax in ((blocks.HEAP+8192,0,0),(blocks.HEAP+4093,0,0),
                                (blocks.HEAP+3455,MASK-11,0),(blocks.END-4*n,1<<32,11)):
                left,right = [observe(g,name,where,values,q,(q+4*n)&MASK,rax) for g in (stock,new)]
                # Unicorn also exposes internal aligned halves on a split
                # unaligned read. Check the complete raw trace, then count
                # exactly the requests matching the actual pointer alignment.
                reads = [a for _,a,_ in left[1] if (a-where)%4 == 0]
                require(left == right and left[0] == (hit if j>=0 else miss) and
                        reads == [where+4*i for i in range(1+j if j>=0 else n)],
                        "ordinary path",name,n,j,where,q)
                totals["ordinary"] += 1
        for tail in range(4):
            base = blocks.END-4*n-tail
            for limit in (n+1,n+17,n+64,0x7fffffff):
                for valid in (False,True):
                    values = other*(n-1) + (match if valid else other) + other[:tail]
                    left,right = [observe(g,name,base,values,0,4*limit) for g in (stock,new)]
                    require(left==right and left[0] == (hit if valid else None), "first fault",name,n,tail,limit)
                    totals["late_hit" if valid else "fault"] += 1
    # Starting from an unreachable cursor immediately before a page edge
    # can make the low-byte compare distinct from a full signed compare.
    left,right = [observe(g,name,blocks.END-4,other,128,276) for g in (stock,new)]
    different = [k for k in left[2] if left[2][k]!=right[2][k]]
    require(left[:2]==right[:2] and left[0] is None and different == ["eflags"], "internal entry witness")
    direct = dict(cursor=128, limit=276, different=different, status=[x[2]["eflags"]&0x8d5 for x in (left,right)])
    state = blocks.registers(Random(9281))
    state.update(rax=0, rbp=key)
    for n in (4,31,32,33,64,108,211,337):
        for j in sorted({i for i in (*range(1,min(n-1,35)), n//2, n-2, *range(47,n,16)) if 0<i<n-1}):
            addr=blocks.HEAP+256+(4 if j%2 else 0)
            state.update(rcx=4*n,rsi=addr,**{d.CUR[name]:0})
            values = other*(j+1)+match+other*(n-j-2)
            for cut, pos in ((j-1,j),(j,n),(j+1,j+1)):
                checked=[]
                for g in (stock,new):
                    stop, regs, data=scan_interference.observe(g,d.SITES[name],state,addr,values,
                                                             cut*4,match+other,destination=4*j)
                    require(stop==(hit if pos<n else miss) and regs[d.CUR[name]]==4*pos and
                            len(g.trace)==min(pos+1,n), "publication",name,n,j,cut)
                    checked.append((data,g.trace.copy(),[g.uc.reg_read(reg) for reg in blocks.REG.values()]))
                require(checked[0]==checked[1], "published state")
                totals["publication"] += 1
    return dict(totals=totals, direct=direct, dispatch=dispatch(raw,parts,name))


def negatives(raw, parts, name):
    part=parts[name]
    code=part.code(raw)
    checks = [op for op in code if countdown.memory(op)]
    early = code[code.index(checks[1])+1]
    second = checks[2]
    gate, = [op for op in code if op.mnemonic == "jg"]
    addr, = [op for op in code if op.mnemonic=="lea" and op.op_str.startswith("eax, ")]
    _,match,other = cases.values(countdown.original(raw,name)[1])
    tests = (("guard",gate,0,0x77,blocks.END-4,other),
             ("page",addr,addr.disp_offset,0xfb,blocks.END-4,other),
             ("early",early,early.imm_offset-1,early.bytes[early.imm_offset-1]^1,blocks.HEAP+128,other*33),
             ("lane",second,second.disp_offset,8,blocks.HEAP+128,other*2+match+other*30))
    witnesses={}
    for label, ins, pos, value, start, data in tests:
        old,bad = machine(raw),machine(raw,parts)
        bad.uc.mem_write(blocks.B+ins.address+pos,bytes([value]))
        left,right = [observe(g,name,start,data,0,132) for g in (old,bad)]
        require(left!=right,"missed control",name,label)
        fields=[k for k in left[2] if left[2][k]!=right[2][k]]
        if label=="guard":
            require(left[:2]==right[:2] and fields==["eflags"],"different flags expected")
        if label=="page":
            require(left[:2]==right[:2] and "rip" in fields, "missing page witness")
        witnesses[label]=dict(at=hex(ins.address+pos), registers=fields,
                              different_reads=left[1]!=right[1], different_exit=left[0]!=right[0])
    return witnesses


def signals(folder,raw,parts,scratch):
    """Link actual signal PCs plus a third, unmodified capacity control."""
    folder.mkdir(mode=0o700)
    options=[]
    body=[".intel_syntax noprefix",".text"]
    for name,(_,head,_,_,_) in page_scan.SITES.items():
        body += [f".globl {name}", name+":","mov [rip+expected_rsp],rsp","push rcx","popfq",
                 "mov rcx,rdx","mov rdx,rsi","mov rsi,rdi"]
        body += ["mov rdi,rdx","mov edx,14"] if name=="econ_resource" else ["mov edi,14"]
        body += [f"mov eax,{scratch}","mov ebx,12","mov ebp,0xb471fad3",
                 *(f"mov r{i}d,{i+11}" for i in range(8,16)),f"jmp read_{name}"]
    for name,(_,head,_,_,_) in page_scan.SITES.items():
        page=head&-4096
        data=raw[head:countdown.original(raw,name)[2]]
        if name in parts:
            data=raw[head:head+9]+parts[name].changes[head+9]
        file=folder/(name+".bin")
        file.write_bytes(data)
        options.append(f"-Wl,--section-start=.query_{name}={page:#x}")
        body += [f'.section .query_{name},"ax",@progbits',f".org {head-page},0xcc",
                 f"read_{name}:",f'.incbin "{file.name}"']
    if parts:
        body.append(d.extra_asm(folder,parts))
        options.append(f"-Wl,--section-start=.dual={d.AT['econ_category']&-4096:#x}")
    body.append('.section .note.GNU-stack,"",@progbits')
    (folder/"probe.S").write_text("\n".join(body)+"\n")
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                    "-Wl,--build-id=none","-Wl,--section-start=.test_table=0x6110000",
                    *options,native.SOURCE,"probe.S","-o","check"],cwd=folder,check=True)
    program=folder/"check"
    identity=d.verify_fixture(program,parts,raw,signal=True)
    output=subprocess.check_output([program],timeout=20)
    rows=list(native.RECORD.iter_unpack(output))
    if not parts and scratch==11:
        native.compare(rows, rows)
    counts=Counter()
    for values,(key,n,tail,q,flags) in zip(rows,native.cases(),strict=True):
        require(values[0]==scratch and values[15]==page_scan.SITES[key][1] and values[20]==native.END,
                "incorrect signal observation")
        counts[key]+=1
    return rows,dict(sha256=identity, output=build.digest(output), count=dict(counts))
