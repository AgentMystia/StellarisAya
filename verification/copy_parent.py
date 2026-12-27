"""Exercise the complete public copy sequence, including live per-insertion pointer changes."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack,pack_into,unpack_from

import unicorn as uc
from unicorn import x86_const as x86

from benchmarks import copy_parent as native
from patcher import build
from . import blocks,insert_events as paired
from .root_flow import require


B,REG=blocks.B,blocks.REG
PTR=blocks.END+0x10000
DEST,SRC,SROWS,K0,R0,K1,R1,NEXT,DEFS=(PTR+i*8192 for i in range(9))
EXTENT=64*4096
STOP=B+0x6100000
STACK=blocks.SP
KEY,ROW=DEST+0x1c,DEST+0x44
MIXES={"stable","source","key_buffer","record_buffer","row_count","change_flag","moved_row"}
ROLES=native.LABELS


def point64(x):
    return pack("<Q",x)


def point32(x):
    return pack("<I",x)


def make_case(i):
    n,k,scale=native.JOBS[i]
    require(n<=352,"prepared storage bound")
    buf=bytearray(EXTENT)
    def put(at,fmt,*vals):
        pack_into("<"+fmt,buf,at-PTR,*vals)
    for pos,keys,rows,size in ((SRC,K1,SROWS,n),(DEST,K0,R0,4)):
        put(pos+0x10,"QII",keys,352,size)
        put(pos+0x38,"QII",rows,352,size)
    put(SRC+0xa8,"IIB",91,0x91234678,3)
    for j in range(n):
        key=((j%127)*149+571)%1024
        bits=(1,0,2,3,(key*261+key//11)%8)[k]
        put(DEFS+key*176+156,"I",bits)
        amt=(-1 if j%2==0 else 1)*(123498769+j*313)
        put(K1+4*j,"I",key)
        put(SROWS+16*j,"qII",amt,key,0x91300000+j)
        put(NEXT+16*j,"qII",amt+101,key,0x91300000+j)
    # The alternate source region ends just below DEFS.
    return buf


class Replay:
    def __init__(self,raw,extra=()):
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([STOP])
        self.raw=raw
        for lo,size in [(0xa2a000,8192),*extra]:
            vm.mem_map(B+lo,size,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
            vm.mem_write(B+lo,raw[lo:lo+size])
        vm.mem_map(B+(native.TABLE&-4096),4096,uc.UC_PROT_READ)
        vm.mem_map(PTR,EXTENT,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        vm.mem_map(STACK&-4096,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        vm.mem_map(STOP,4096,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
        vm.mem_write(B+native.TABLE,point64(DEFS))
        vm.hook_add(uc.UC_HOOK_CODE,self.step)
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.data)
        self.empty=vm.context_save()

    def step(self,vm,pc,size,_):
        self.pc=pc-B
        self.pcs.append(self.pc)
        if self.pc in (0xa2ae48,0xa2ae5a,0xa2aeff,0xa2af11):
            self.calls.append((self.pc,self.record(),bytes(vm.mem_read(STACK-256,256))))

    def record(self):
        return tuple(self.vm.reg_read(r) for r in paired.SNAPSHOT.values())

    def data(self,vm,kind,at,size,value,_):
        out=kind==uc.UC_MEM_WRITE
        if out:
            require(size<=8,"unsupported store")
            payload=(value%(1<<(8*size))).to_bytes(size,"little")
        else:
            payload=bytes(vm.mem_read(at,size))
        event=(self.pc,"store" if out else "load",at,size,payload)
        self.all.append(event)
        if STACK-4096<=at<STACK:
            return
        self.public.append(event)
        if self.done or self.kind=="stable":
            return
        # Inject only at a named public action, never at an instruction count.
        if out and at==KEY and payload==point32(1):
            if self.kind=="source":
                vm.mem_write(SRC+0x38,point64(NEXT))
            elif self.kind=="key_buffer":
                vm.mem_write(DEST+16,point64(K1))
            elif self.kind=="record_buffer":
                vm.mem_write(DEST+56,point64(R1))
            elif self.kind=="row_count":
                vm.mem_write(ROW,point32(1))
            elif self.kind=="change_flag":
                vm.mem_write(DEFS+((149+571)%1024)*176+156,point32(0))
            else:
                return
        elif self.kind=="moved_row" and out and at==ROW and payload==point32(1):
            vm.mem_write(DEST+56,point64(R1))
        else:
            return
        self.done=True

    def run(self,index,kind="stable"):
        require(kind in MIXES,"publication")
        job=native.JOBS[index]
        n,k,scale=job
        vm=self.vm
        vm.context_restore(self.empty)
        buf=make_case(index)
        vm.mem_write(PTR,bytes(buf))
        vm.mem_write(STACK-384,b"\xbd"*384)
        vm.mem_write(STACK-8,point64(STOP))
        registers=blocks.registers(Random(27144646+index))
        registers.update(rdi=DEST,rsi=SRC,rdx=scale,rcx=0xffffffff if k<2 else 1,r8=2 if k>=3 else 0,rsp=STACK-8)
        for name,value in registers.items():
            vm.reg_write(REG[name],value)
        vm.reg_write(x86.UC_X86_REG_MXCSR,0x1f80)
        self.kind=kind
        self.done=False
        self.pcs,self.public,self.all,self.calls=[],[],[],[]
        vm.emu_start(B+native.START,0,count=100000)
        require(vm.reg_read(REG["rip"])==STOP and vm.reg_read(REG["rsp"])==STACK and
                (kind=="stable" or self.done),"copy incomplete",index,kind)
        final=bytes(vm.mem_read(PTR,len(buf)))
        count=lambda at:unpack_from("<I",final,at-PTR)[0]
        records=count(ROW)
        keys=count(KEY)
        require(len(self.calls)==2*keys and records==keys+(kind=="row_count"),"append count")
        source_reads=[e for e in self.public if e[1]=="load" and e[2]==SRC+56]
        lookups=[e for e in self.public if e[1]=="load" and e[2]>=DEFS and e[2]<DEFS+1024*176]
        require(len(source_reads)==n==len(lookups),"missing reload")
        if kind=="stable":
            expected=native.inputs(index)
            require(len(expected)==records and
                    all(unpack_from("<qII",final,R0-PTR+j*16)==r and count(K0+4*j)==r[1]
                        for j,r in enumerate(expected)),"wrong result")
        return dict(state=self.record(),stack=bytes(vm.mem_read(STACK-384,384)),calls=self.calls,
                    heap=final,events=self.all,public=self.public)


def bound(raw,image):
    require(build.digest(raw)==ROLES["O"] and build.digest(image)==ROLES["M"],"different game")
    checks=Counter()
    digest=sha256()
    ref,other=Replay(raw),Replay(image)
    for i,(n,k,s) in enumerate(native.JOBS):
        for name in sorted(MIXES) if n==7 and k==0 else ("stable",):
            original=ref.run(i,name)
            observed=other.run(i,name)
            require(original==observed and paired.expected_pcs(ref.pcs)==other.pcs,
                    "different complete copy",i,name)
            checks[name]+=1
            checks.update(instructions_O=len(ref.pcs),instructions_M=len(other.pcs),
                          memory=len(ref.all),public=len(ref.public),insertions=len(ref.calls))
            digest.update(repr((i,name,original["events"],original["state"])).encode())
            digest.update(original["stack"])
            digest.update(original["heap"])
    return dict(original=ROLES["O"],candidate=ROLES["M"],totals=checks,trace=digest.hexdigest())


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("trial",type=Path)
    args=cli.parse_args()
    print(json.dumps(bound(args.stock.read_bytes(),args.trial.read_bytes()),sort_keys=True,indent=1))
