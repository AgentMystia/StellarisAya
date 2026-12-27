"""Verify the three grid sweeps against a signed integer specification.

Only the choice of a switch arm is specialized. Data traffic and the
three stores (even when two rows overlap) stay in their original order.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack, unpack_from
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, build, unwind
from .blocks import B, REG, SP, HEAP, q, registers
from .compact_roots import DIS
from .root_flow import take, require

START, END = 0x25b7920, 0x25b7c27
TABLES = (0x399bec0,0x399bed0,0x399bee0)
CASES = ((0x25b79d4,0x25b7960,0x25b79f0,0x25b7a10),
         (0x25b7ad0,0x25b7a60,0x25b7af0,0x25b7b10),
         (0x25b7bc5,0x25b7b60,0x25b7be0,0x25b7c00))
SPANS = ((0x25b79c5,0x25b79cb,0x25b79d4), (0x25b7ac4,0x25b7ac7,0x25b7ad0),
         (0x25b7bb9,0x25b7bbc,0x25b7bc5))
GAPS = ((0x25b79ea,0x25b79f0), (0x25b7a09,0x25b7a10),
        (0x25b7a54,0x25b7a60), (0x25b7b55,0x25b7b60))
VER = {"S":(), "Z":(0,), "T":(3,), "B":(0,3)}
EXIT = B+START-1
STOP = HEAP+8192


def digest(raw):
    return sha256(raw).hexdigest()


def intervals(direct):
    return [(a, c if 3 in direct else b) for a,b,c in SPANS]+(list(GAPS) if 3 in direct else [])


def classification():
    """All flag byte combinations, including the ignored high bit of ADD BL,BL."""
    counts=Counter()
    for left in range(256):
        doubled=(2*left)&255
        for right in range(256):
            # MOVZX zeroes all other bits before ADD and OR write only the low byte.
            register=doubled|right
            native=register&255
            require(register == native and (not (doubled or right)) == (native==0),
                    "classification flags")
            counts[native]+=1
    require(len(counts)==256 and sum(counts.values())==65536,"byte coverage")
    return dict(keys=len(counts), byte_pairs=sum(counts.values()),
                valid=sum(counts[k] for k in range(4)), zero=counts[0], three=counts[3])


def make(raw, label):
    direct = VER[label]
    require(digest(raw) == ORIGINAL, "grid input")
    if not direct:
        return raw
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp)/"grid.o"
        subprocess.run(["gcc", "-c", "-DZERO="+str(int(0 in direct)), "-DTHREE="+str(int(3 in direct)),
                        build.PATCHES/"distance.S", "-o", obj], check=True)
        elf = ELFFile(BytesIO(obj.read_bytes()))
        require(elf.get_section_by_name(".rela.distance") is None, "unresolved grid reference")
        section = elf.get_section_by_name(".distance").data()
    image = bytearray(raw)
    for a,b in intervals(direct):
        require(0 <= a-START < b-START <= len(section), "interval")
        image[a:b] = section[a-START:b-START]
    return bytes(image)


def code(raw, product, label, *, combined=False):
    """Tie the direct cases to the original targets and first flag consumers."""
    direct = VER[label]
    require(digest(raw) == ORIGINAL, "source")
    previous = START if combined else 0
    for a,b in sorted(intervals(direct)):
        require(previous <= a < b and raw[previous:a] == product[previous:a], "additional edit")
        previous = b
    stop = END if combined else len(raw)
    require((len(product)>=END if combined else len(raw)==len(product)) and
            raw[previous:stop] == product[previous:stop], "trailing edit")
    elf = ELFFile(BytesIO(raw))
    base,info = unwind._info(elf)
    frame = info._parse_entry_at(dict(unwind.index(elf))[START]-base)
    require(START+frame["address_range"] == END and not frame.lsda_pointer,"grid frame")
    require(all(unwind._state(frame,p) == unwind._state(frame,SPANS[0][0])
                for a,b in intervals(direct) for p in range(a,b)), "stack change")
    for table,cases in zip(TABLES,CASES,strict=True):
        require(any(s["p_type"]=="PT_LOAD" and s["p_flags"] == 4 and
                    s["p_offset"]==s["p_vaddr"]<=table<table+16<=s["p_vaddr"]+s["p_filesz"]
                    for s in elf.iter_segments()), "writable or moved grid table")
        require(tuple(table+n for n in unpack_from("<4i",raw,table))==cases and
                raw[table:table+16]==product[table:table+16], "grid table")
    for pos,reg,target in zip((0x25b7956,0x25b7a4b,0x25b7b4c),("r14","r10","r8"),TABLES,strict=True):
        take(DIS,product,pos,f"lea {reg}, [rip + {target-pos-7:#x}]")
    for j, (a, b, c) in enumerate(SPANS):
        word, byte, reg, key = (("ebx","bl","rbx","r14"), ("ecx","cl","rcx","r10"),
                                ("ebx","bl","rbx","r8"))[j]
        target = f"movsxd {reg}, dword ptr [{key} + {reg}*4]"
        tail = (f"add {reg}, {key}", f"jmp {reg}")
        prefix = ("add ebp, 1",) if not j else ()
        require(take(DIS, raw, a, *prefix, f"movzx {word}, {byte}", target, *tail)==c,
                "native grid dispatch")
        steps = ["lea ebp, [rbp + 1]"] if not j else []
        if 0 in direct:
            steps.append(f"je {CASES[j][0]:#x}")
        if 3 in direct:
            pc = GAPS[j+1 if j else 0][0]
            steps += [f"cmp {byte}, 3", f"je {CASES[j][3]:#x}", f"jmp {pc:#x}"]
            if not j:
                end = take(DIS,product,pc,target,"jmp 0x25b7a09")
                require(end==GAPS[0][1], "first stub")
                take(DIS,product,GAPS[1][0],*tail)
            else:
                take(DIS,product,pc,target,*tail)
            end = take(DIS,product,a,*steps)
            require(end<=c and product[end:c]==b"\x90"*(c-end), "grid padding")
        else:
            require(take(DIS,product,a,*steps,"nop",target,*tail)==c, "short dispatch")
        # The OR operand is the last mutable read before the switch.
        prior = (("movzx ebx, byte ptr [rax + r12*4 + 8]", "add bl, bl",
                  "or bl, byte ptr [rax + r8*4 + 8]"),
                 ("movzx ecx, byte ptr [rax + r14*4 + 8]", "add cl, cl",
                  "or cl, byte ptr [rax + rbx*4 + 8]", "movsx ebx, r11w"),
                 ("movzx ebx, byte ptr [rcx + rsi*4 + 8]", "add bl, bl",
                  "or bl, byte ptr [rcx + rdx*4 + 8]", "movsx edx, r9w"))[j]
        require(take(DIS, raw, (0x25b79b8,0x25b7ab4,0x25b7baa)[j], *prior) == a, "upper bits")
        # Both direct cases overwrite the target register and all status
        # bits before the next original memory operand or side effect.
        body = (("imul r13d, r13d","movsx ebx, bp","imul ebx, ebx","add ebx, r13d"),
                ("movsx ecx, bp","imul ecx, ecx","imul ebx, ebx","add ebx, ecx"),
                ("movsx ebx, bp","imul ebx, ebx","imul edx, edx","add edx, ebx"))[j]
        for n in (0,3):
            suffix = ["neg "+("edx" if j==2 else "ebx")] if n==3 else []
            take(DIS,product,CASES[j][n],*body,*suffix)
    return dict(arms=list(direct), changed=sum(a!=b for a,b in
                zip(raw[START:END],product[START:END],strict=True)))


def signed(x, width):
    return (x + (1 << (width-1))) % (1 << width) - (1 << (width-1))


def model(data, row, delta, count):
    """Rows in the synthetic fixture never require wrapping a 32-bit index."""
    out = bytearray(data)
    def step(i,j,vertical):
        dst, src = 12*i, 12*j
        x,y = unpack_from("<hh",out,src)
        x,y = signed(x+int(not vertical),16), signed(y+int(vertical),16)
        d,flag = unpack_from("<iB",out,dst+4)
        key = flag*2+out[src+8]
        if key == 1:
            x,y,t = 0,0,0
        elif key == 2:
            x,y,t = (0,1,-1) if vertical else (1,0,-1)
        else:
            t = signed((1 if not key else -1)*(x*x+y*y),32)
        if (t<d if key<2 else t>d):
            out[dst:dst+8] = pack("<hhi",x,y,t)
    a = row*count
    for x in range(a,a+count):
        step(x,x+delta*count,True)
    for x in range(a+1,a+count):
        step(x,x-1,False)
    for x in reversed(range(a,a+count-1)):
        step(x,x+1,False)
    return bytes(out)


class Sweep:
    def __init__(self,image):
        vm = self.vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([EXIT])
        for addr,perm in ((START,uc.UC_PROT_READ|uc.UC_PROT_EXEC),(TABLES[0],uc.UC_PROT_READ)):
            p = addr & ~4095
            vm.mem_map(B+p,4096,perm)
            vm.mem_write(B+p,bytes(image[p:p+4096]))
        vm.mem_map(SP & ~4095,4096)
        vm.mem_map(HEAP,8192)
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID, self.invalid)
        self.clean = vm.context_save()

    def access(self,u,kind,addr,size,value,_):
        if B+TABLES[0]<=addr<B+TABLES[-1]+16:
            require(size==4 and kind==uc.UC_MEM_READ,"switch access")
            self.tables.append(addr-B)
            return
        read = kind==uc.UC_MEM_READ
        if read and addr+size > STOP and HEAP <= addr < SP-4096:
            return
        pc = u.reg_read(REG["rip"])-B
        if self.write and pc==self.write[0]:
            u.mem_write(self.write[1], self.write[2])
            self.write = None
        if read:
            value=int.from_bytes(u.mem_read(addr,size),"little")
        self.events.append((pc,kind,addr,size,value % (1<<(size*8))))

    def invalid(self,u,kind,addr,size,value,_):
        self.fault=(kind,addr,size)
        return False

    def run(self,state,data,at,write=None):
        u = self.vm
        u.context_restore(self.clean)
        self.events,self.tables,self.fault,self.write=[],[],None,write
        u.mem_write(SP-128,b"\xcc"*128+q(EXIT))
        u.mem_write(HEAP+8,q(at))
        if data:
            u.mem_write(at,data)
        for k,v in state.items():
            u.reg_write(REG[k],v)
        try:
            u.emu_start(B+START,0,count=30000)
        except uc.UcError as exc:
            require(self.fault and exc.errno in (uc.UC_ERR_READ_UNMAPPED,uc.UC_ERR_WRITE_UNMAPPED),
                    "unexpected sweep failure",exc)
        regs = tuple(u.reg_read(r) for r in REG.values())
        require(self.write is None and (self.fault or u.reg_read(REG["rip"])==EXIT), "unfinished sweep")
        return (regs,bytes(u.mem_read(at,len(data))) if data else b"",self.events,self.fault,
                bytes(u.mem_read(SP-128,136)))


def verify(raw, images, *, combined=False):
    results = {k:code(raw,v,k,combined=combined)|dict(image=digest(v)) for k,v in images.items() if k!="S"}
    require(images["S"] == raw,"missing control")
    engines = {k:Sweep(v) for k,v in images.items()}
    r = Random(27144646)
    counts=Counter()
    reads=Counter()
    def check(row,delta,n,data,at=HEAP+64,write=None):
        regs = registers(r)|dict(rdi=row, rsi=delta & 0xffffffff, rdx=n, rcx=HEAP)
        original=engines["S"].run(regs,data,at,write)
        if original[3]:
            counts["faults"]+=1
        elif write:
            counts["updates"]+=1
        else:
            require(original[1]==model(data,row,delta,n),"grid specification",row,delta,n)
            counts["normal"]+=1
        for k,engine in engines.items():
            if k!="S":
                outcome=engine.run(regs,data,at,write)
                require(outcome==original, "sweep state", k, row,delta,n,len(data),write,
                        [j for j in range(5) if original[j]!=outcome[j]])
            expected = [t for t in engines["S"].tables if (t-TABLES[0])%16//4 not in VER[k]]
            require(engine.tables==expected, "table order", k)
            reads[k]+=len(engine.tables)
    limits = (-32768,-32767,-1,0,1,32766,32767)
    for n in (0,1,2,3,4,5,7,8,15,31):
        for i in range(64):
            row,delta = ((0,1),(1,-1),(0,0))[i%3]
            data=b"".join(pack("<hhiB3s",r.choice(limits),r.choice(limits),
                           r.choice((-2**31,-1,0,1,2**31-1,signed(r.getrandbits(32),32))),
                           (i >> (j%6)) & 1,r.randbytes(3)) for j in range(2*n))
            check(row,delta,n,data)
    for prefix in range(0,96):
        check(0,1,4,bytes(prefix),at=STOP-prefix)
    for a in range(4):
        for b in range(4):
            words = b"".join(pack("<hhiB3x",3,0,-101 if a & (1<<j) else 101,
                                  (a>>j)&1) for j in range(2))
            data=words*2
            for pc,offset in ((0x25b79c0,32), (0x25b7abc,8), (0x25b7bb1,20)):
                check(0,1,2,data,write=(pc,HEAP+64+offset,bytes([b&1])))
            # The separate upper-half read after a full dword read matters.
            for pc,offset in ((0x25b7aaa,2),(0x25b7ba0,14)):
                check(0,1,2,data,write=(pc,HEAP+64+offset,pack("<h",b*100)))
    return dict(original=ORIGINAL, variants=results, cases=dict(counts),table_reads=dict(reads))


def controls(raw, product):
    """Reversing each shortcut must change an actual parent invocation."""
    native = Sweep(raw)
    broken = {}
    n = 4
    data=b"".join(pack("<hhiB3x",3,4,100000,0) for _ in range(2*n))
    regs=registers(Random(27144646))|dict(rdi=0,rsi=1,rdx=n,rcx=HEAP)
    good=native.run(regs,data,HEAP+64)
    for pc in (0x25b79c8,0x25b7ac4,0x25b7bb9):
        image=bytearray(product)
        require(image[pc]==0x74,"expected zero arm")
        # Flip the shortcut for a row of different classifications.
        image[pc]=0x75
        alt=Sweep(image)
        seen=False
        for pattern in (b"\1"*n+b"\0"*n,b"\0\1"*n,b"\1"*2*n):
            cells=bytearray(data)
            cells[8::12]=pattern
            for i,p in enumerate(pattern):
                if p:
                    cells[12*i+4:12*i+8]=pack("<i",-100000)
            a,b=[m.run(regs,bytes(cells),HEAP+64) for m in (native,alt)]
            if a[1]!=b[1]:
                broken[hex(pc)]=dict(flags=list(pattern), different_bytes=sum(x!=y for x,y in zip(a[1],b[1])))
                seen=True
                break
        require(seen,"weak grid control",hex(pc))
    require(good[1]==model(data,0,1,n),"control fixture")
    return broken


def experiment(stock, path):
    raw = stock.read_bytes()
    images = {k:make(raw,k) for k in VER}
    report=verify(raw,images)
    path.mkdir(mode=0o700,parents=True)
    for label,image in images.items():
        (path/f"{label}.sweep").write_bytes(image[START:END])
    (path/"constants").write_bytes(raw[TABLES[0]:TABLES[-1]+16])
    (path/"proof.json").write_text(json.dumps(report,sort_keys=True,indent=1)+"\n")
    return report


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("folder",type=Path)
    args=parser.parse_args()
    output=experiment(args.original,args.folder)
    source=args.original.read_bytes()
    print(json.dumps(output | dict(classifications=classification(),
                                   negative=controls(source,make(source,"Z"))),indent=1))
