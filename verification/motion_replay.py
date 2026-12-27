"""Replay pointer-free calls to 27144646's enclosing movement function.

The old Motion fixture supplies the actual entry, stack and native helper
pages. Call records carry only values. The database slot is materialized in
a sparse local table. No runtime addresses travel with a record.
"""
from random import Random
from struct import Struct,pack_into,unpack_from

import unicorn as uc
from unicorn import x86_const as x86

from . import blocks, movement as motion
from .root_flow import LOOPS,require


MASK=(1<<64)-1
SIGN=1<<63
POINT=Struct("<qqqIBB")
COEFF=(0x8d8,0x8e0,0xb10,0xb20,0x1038)
DB_STATES=("unused","absent","bounds","empty","stale","found")
TABLE=0x300000000
INPUT=Struct("<25Q")
OUTPUT=Struct("<10Q")
RETURN=0x1c2d38b
HEIGHT=0x13bc904
LOOKUP=0x13bd080
LOOKUP_RETURN=0x13bd0ba
STARTS={seq[1]:k[-1] for k,seq in LOOPS.items()}
ENDS={seq[-1]:k[-1] for k,seq in LOOPS.items()}
READ_FIELDS={"angle":motion.ANGLE,"factor":motion.FACTOR,
             "vx":motion.VECTOR,"vy":motion.VECTOR+8}
OUT_RANGES=((motion.POINT+8,30),(motion.ANGLE,8),(motion.VECTOR,16),(motion.FACTOR,8))
IN_RANGES=(*OUT_RANGES,(motion.OBJECT+0xab0,30),*((motion.OBJECT+a,8) for a in COEFF),
           (motion.DB+0x18,12),(motion.SYSTEM+8,4),(motion.INVALID+8,4),(blocks.B+0x4ac1937,1),
           (blocks.B+0x4ac2270,16),(blocks.B+0x4b0eff8,8),(blocks.B+0x3af7000,4096))
XMM=tuple(getattr(x86,"UC_X86_REG_XMM"+str(i)) for i in range(16))


def number(x,bits=64,*,signed=False):
    lo=-(1<<(bits-1)) if signed else 0
    hi=(1<<(bits-int(signed)))-1
    require(type(x) is int and lo<=x<=hi,"out of range",x,bits)
    return x


def s64(x):
    return x-(1<<64) if x>=SIGN else x


def point(value):
    require(isinstance(value,(list,tuple)) and len(value)==6,"point fields")
    return [*(number(x,signed=True) for x in value[:3]),number(value[3],32),
            number(value[4],8),number(value[5],8)]


def route(roots):
    return {("a",):"a",("b","c"):"bc"}.get(tuple(item["site"] for item in roots),"other")


def decode(item):
    """Validate a call and return the native fixture's 25-word value layout."""
    require(item["kind"]=="call" and number(item["overlap"],36)==0,"non-disjoint call")
    data=item["input"]
    origin,target=point(data["origin"]),point(data["point"])
    require(len(data["coeff"])==5,"coefficient count")
    coeff=[number(v,signed=True) for v in data["coeff"]]
    # Unobserved outputs start at zero. Their first accesses must be writes.
    angle,factor=(0 if data[k] is None else number(data[k],signed=True) for k in ("angle","factor"))
    enabled,period=number(data["enabled"],8),number(data["period"])
    db=data.get("db") or {"state":"unused"}
    tag=db["state"]
    require(tag in DB_STATES,"database state",tag)
    index=target[3]&0xffffff
    if tag=="unused":
        size=slot=selected=0
    else:
        size=number(db["length"],32)
        slot=0 if db["slot"] is None else number(db["slot"],32)
        selected=number(db["selected"],32)
        require(tag!="absent" or size==0,"absent database length")
        require(tag in ("stale","found") or db["slot"] is None,"unexpected slot")
        if tag=="bounds":
            require(index>=size,"in-bounds index")
        if tag in ("empty","stale","found"):
            require(index<size,"out-of-bounds slot")
        if tag in ("stale","found"):
            require(db["slot"] is not None and (slot==target[3])==(tag=="found"),"slot identity")
        if tag=="found":
            require(selected==slot,"selected ID")
    values=origin+coeff+target+[angle,factor,enabled,period,DB_STATES.index(tag),size,slot,selected]
    require(len(values)==25,"motion layout")
    return tuple(n&MASK for n in values)


def output_words(output):
    require(len(output["vector"])==2,"vector width")
    tail=[output["angle"],*output["vector"],output["factor"]]
    return tuple(v&MASK for v in point(output["point"])+[number(x,signed=True) for x in tail])


def output_value(buf):
    def read(ptr,fmt):
        return unpack_from("<"+fmt,buf,ptr-motion.OBJECT)
    return dict(point=list(POINT.unpack_from(buf,motion.POINT+8-motion.OBJECT)),
                angle=read(motion.ANGLE,"q")[0],vector=list(read(motion.VECTOR,"qq")),
                factor=read(motion.FACTOR,"q")[0])


def snapshot(vm):
    return (tuple(vm.reg_read(r) for r in blocks.REG.values()),
            tuple(vm.reg_read(r) for r in XMM),vm.reg_read(x86.UC_X86_REG_MXCSR))


class Replay:
    """One image can be reused for many calls. Each call resets the guest."""
    def __init__(self,image,*,detailed=False):
        self.motion=motion.Motion(image)
        self.vm=self.motion.guest.uc
        self.initial=self.vm.context_save()
        self.pages=set()
        self.detailed=detailed
        self.code=image
        if detailed:
            self.vm.hook_add(uc.UC_HOOK_CODE,self._instruction)
            self.vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self._memory)
        else:
            for rva in (*STARTS,*ENDS,LOOKUP,LOOKUP_RETURN,HEIGHT,RETURN):
                self.vm.hook_add(uc.UC_HOOK_CODE,self._instruction,begin=blocks.B+rva,end=blocks.B+rva)
            self.vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self._memory,
                             begin=motion.ANGLE,end=motion.FACTOR+7)

    def _instruction(self,vm,address,size,_):
        pc=address-blocks.B
        require(pc!=HEIGHT,"height calculation outside the planar fixture",self.tick)
        if pc in STARTS:
            site=STARTS[pc]
            require(self.active is None,"overlapping integer roots")
            self.active=site
            value=vm.reg_read(blocks.REG["rdi" if site=="a" else "rcx"])
            self.roots.append(dict(tick=self.tick,kind="root",site=site,n=value))
            if self.detailed:
                self.events.append(("enter",site,snapshot(vm)))
        if pc in ENDS:
            site=ENDS[pc]
            require(self.active==site,"root exit without entry",hex(pc))
            self.active=None
            if self.detailed:
                self.events.append(("leave",site,snapshot(vm)))
        if pc==LOOKUP:
            require(self.db_state!="unused","missing database query",self.tick)
            self.lookups+=1
        if pc==LOOKUP_RETURN:
            pointer=vm.reg_read(blocks.REG["rax"])
            expected=motion.SYSTEM if self.db_state=="found" else motion.INVALID
            require(pointer==expected,"unexpected database row",self.tick)
            self.selected.append(unpack_from("<I",vm.mem_read(pointer+8,4))[0])
        if pc==RETURN:
            self.returned=True
        if self.detailed and self.active is None:
            self.events.append(("instruction",pc,self.code[pc:pc+size]))

    def _memory(self,vm,kind,address,size,value,_):
        write=kind==uc.UC_MEM_WRITE
        for name,ptr in READ_FIELDS.items():
            if address<ptr+8 and ptr<address+size:
                require(address<=ptr and ptr+8<=address+size,"partial output access",name)
                self.first.setdefault(name,"write" if write else "read")
        if not self.detailed:
            return
        require(self.active is None,"data access in register-only interval",self.active)
        pc=vm.reg_read(blocks.REG["rip"])-blocks.B
        reserved=blocks.STACK-0x4000<=address and address+size<=blocks.SP
        if write:
            require(size<=8,"wide write requires a full-width hook",hex(pc),size)
            payload=value&((1<<(size*8))-1)
            require(reserved or any(lo<=address and address+size<=lo+n for lo,n in OUT_RANGES),
                    "unexpected caller write",hex(pc),size)
            if reserved:
                self.stack_bytes.update(range(address,address+size))
        else:
            if reserved:
                require(self.stack_bytes.issuperset(range(address,address+size)),
                        "uninitialized stack read",hex(pc),size)
            else:
                require((address==self.slot_address and size==8) or
                        any(lo<=address and address+size<=lo+n for lo,n in IN_RANGES),
                        "unrecorded input read",hex(pc),size)
            payload=bytes(vm.mem_read(address,size))
        self.events.append(("write" if write else "read",pc,address,size,payload))

    def _prepare(self,item):
        words=decode(item)
        initial=bytearray(0x4000)
        def put(ptr,fmt,*args):
            pack_into("<"+fmt,initial,ptr-motion.OBJECT,*args)
        def put_point(ptr,p):
            POINT.pack_into(initial,ptr-motion.OBJECT,*(s64(x) for x in p[:3]),*p[3:])
        put_point(motion.OBJECT+0xab0,words[:6])
        for off,v in zip(COEFF,words[6:11],strict=True):
            put(motion.OBJECT+off,"Q",v)
        put_point(motion.POINT+8,words[11:17])
        put(motion.ANGLE,"Q",words[17])
        put(motion.FACTOR,"Q",words[18])
        enabled,period,mode,length,slot,selected=words[19:]
        self.db_state=DB_STATES[mode]
        self.db_id=selected
        db=0 if self.db_state in ("absent","unused") else motion.DB
        self.vm.mem_write(blocks.B+0x4ac2270,blocks.q(db)+blocks.q(motion.INVALID))
        put(motion.DB+0x18,"QI",TABLE,length)
        put(motion.SYSTEM+8,"I",slot)
        put(motion.INVALID+8,"I",selected)
        self.slot_address=None
        if self.db_state in ("empty","stale","found"):
            at=TABLE+(words[14]&0xffffff)*16+8
            self.slot_address=at
            page=at&-4096
            if page not in self.pages:
                self.vm.mem_map(page,4096,uc.UC_PROT_READ)
                self.pages.add(page)
            self.vm.mem_write(at,blocks.q(0 if self.db_state=="empty" else motion.SYSTEM))
        state=blocks.registers(Random(27144646+self.tick))
        state.update(rdi=motion.OBJECT,rsi=motion.POINT,rdx=motion.ANGLE,rcx=motion.VECTOR,
                     r8=motion.FACTOR,rsp=blocks.SP-8)
        return bytes(initial),state,enabled,period

    def replay_one(self,item,*,check=True):
        self.vm.context_restore(self.initial)
        self.vm.mem_write(blocks.STACK-0x4000,b"\xa5"*0x4000)
        self.tick=number(item["tick"])
        self.roots=[]
        self.first={}
        self.events=[]
        self.stack_bytes=set(range(blocks.SP-8,blocks.SP))
        self.selected=[]
        self.active=None
        self.lookups=0
        self.returned=False
        args=self._prepare(item)
        buf,csr=self.motion.run(*args)
        require(self.returned and self.active is None,"parent did not return",self.tick)
        require(self.selected==[self.db_id]*self.lookups,"selected system ID",self.tick)
        require(all(self.first.get(k)=="write" for k in ("vx","vy")),"vector first access",self.first)
        if self.detailed:
            self.events.append(("return",snapshot(self.vm),csr,bytes(buf),
                                bytes(self.vm.mem_read(blocks.SP-0x1000,0x1000))))
        result=dict(tick=self.tick,route=route(self.roots),output=output_value(buf),roots=self.roots)
        if check:
            for k in ("angle","factor"):
                require((item["input"][k] is not None)==(self.first.get(k)=="read"),
                        "first-read field",self.tick,k,self.first.get(k))
            require(result["route"]==item["route"],"different route",self.tick,result["route"])
            require(output_words(result["output"])==output_words(item["output"]),
                    "different result",self.tick,result["output"])
        return result


def replay_one(image,item,*,check=True):
    return Replay(image).replay_one(item,check=check)
