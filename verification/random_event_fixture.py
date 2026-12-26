"""Isolated Linux 4.6.2 event execution. No game process or external input.

The synthetic object layout and first ten inputs correspond to
tools/analysis/cases/event_options.py and its stored original-ELF vectors.
In addition, put real AND, OR and constant truth nodes inside the option
predicates, and observe the caller, receiver and state of every draw.
"""
from collections import Counter
import io
import math
import struct

from elftools.elf.elffile import ELFFile
import unicorn as U
from unicorn import x86_const as X


BASE,HEAP,TOP,TLS,STOP = 0x10000000,0x20000000,0x30000000,0x40010000,0x1000
FRAME = TOP-0x80010
GLOBAL,MIRROR = BASE+0x4CC3F70,BASE+0x4CC4344
SCOPE = FRAME-0x3A0+0x68
MASK = 0xffffffff
ARG = (X.UC_X86_REG_RDI,X.UC_X86_REG_RSI,X.UC_X86_REG_RDX,
       X.UC_X86_REG_RCX,X.UC_X86_REG_R8,X.UC_X86_REG_R9)
ROOT,AND,OR,ALWAYS = 0x456AC28,0x456AB18,0x4730B30,0x4731F30
STAGES = {0x1248F82:"validate",0x124AE87:"and_child",0x2D753DA:"or_head",
          0x2D75408:"or_next"}


def check(value,*reason):
    if not value:
        raise ValueError(*reason)


def pack(*words):
    return struct.pack("<"+"I"*len(words),*(w&MASK for w in words))


def q(*words):
    return struct.pack("<"+"Q"*len(words),*(w&0xffffffffffffffff for w in words))


def word(counter,stream):
    """Unsigned-word formula from src/game/rng/rng.hpp, checked against
    both stored oracle values and execution of the actual instructions."""
    x = (counter*0xb5297a4d+stream)&MASK
    x = ((x^(x>>8))+0x68e31da4)&MASK
    x = ((x^(x<<8))*0x1b56c4e9)&MASK
    x = ((x^(x>>8))*0x92d68ca2)&MASK
    return x^(x>>8)


class Guest:
    def __init__(self,data):
        self.uc = u = U.Uc(U.UC_ARCH_X86,U.UC_MODE_64)
        elf = ELFFile(io.BytesIO(data))
        # Populate only relocation slots in writable segments. All other
        # imports keep their default unbound stubs, and cannot run unnoticed.
        reloc = list(struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()))
        for seg in elf.iter_segments():
            if seg["p_type"]!="PT_LOAD":
                continue
            a,n = seg["p_vaddr"],seg["p_memsz"]
            start = a & -4096
            perms = U.UC_PROT_READ
            if seg["p_flags"]&2:
                perms |= U.UC_PROT_WRITE
            if seg["p_flags"]&1:
                perms |= U.UC_PROT_EXEC
            u.mem_map(BASE+start,((a+n+4095)&-4096)-start,perms)
            content = bytearray(seg.data())
            if perms&U.UC_PROT_WRITE:
                for p,kind,target in reloc:
                    if kind==8 and a<=p and p+8<=a+len(content):
                        struct.pack_into("<Q",content,p-a,BASE+target)
            u.mem_write(BASE+a,bytes(content))
        for start,length in ((HEAP,0x200000),(TOP-0x200000,0x200000),(TLS-0x10000,0x11000)):
            u.mem_map(start,length,U.UC_PROT_READ|U.UC_PROT_WRITE)
        u.mem_map(STOP,4096,U.UC_PROT_READ)
        u.reg_write(X.UC_X86_REG_FS_BASE,TLS)
        u.reg_write(X.UC_X86_REG_MXCSR,0x1f80)
        self.cursor = HEAP
        self.imports = Counter()
        plt = elf.get_section_by_name(".rela.plt")
        symbols = elf.get_section(plt["sh_link"])
        self.names = {r["r_offset"]:symbols.get_symbol(r["r_info_sym"]).name
                      for r in plt.iter_relocations() if r["r_info_type"]==7}
        self.hooks = [u.hook_add(U.UC_HOOK_CODE,self.external,begin=BASE+0x800000,end=BASE+0x802b00)]
        for pc in (0x3494A70,0x3494AC0):
            self.watch(pc,self.external)
        self.old = u.context_save()

    def __enter__(self):
        return self

    def __exit__(self,*args):
        for h in self.hooks:
            self.uc.hook_del(h)
        self.hooks.clear()
        self.old = self.uc = None

    def write(self,a,raw):
        self.uc.mem_write(a,raw)

    def get(self,a,n=8):
        return int.from_bytes(self.uc.mem_read(a,n),"little")

    def state(self,a):
        return struct.unpack("<II",self.uc.mem_read(a,8))

    def alloc(self,n):
        result = self.cursor
        self.cursor += (max(1,n)+15)&-16
        check(self.cursor<=HEAP+0x200000,"guest heap")
        self.write(result,bytes(n))
        return result

    def external(self,u,pc,size,user):
        a = u.reg_read(ARG[0])
        value = 0
        if pc-BASE in (0x3494A70,0x3494AC0):
            name = "diagnostic"
        else:
            check(bytes(u.mem_read(pc,2))==b"\xff\x25","unrecognized import",hex(pc-BASE))
            slot = pc-BASE+6+struct.unpack("<i",u.mem_read(pc+2,4))[0]
            name = self.names[slot]
            if name=="__cxa_guard_acquire":
                value = 1
            elif name in ("log2","ceil"):
                old = u.reg_read(X.UC_X86_REG_XMM0)&0xffffffffffffffff
                x, = struct.unpack("<d",q(old))
                v = math.log2(x) if name=="log2" else math.ceil(x)
                u.reg_write(X.UC_X86_REG_XMM0,int.from_bytes(struct.pack("<d",v),"little"))
            elif name in ("_Znam","_Znwm"):
                value = self.alloc(a)
            elif name in ("memcpy","memmove","memset"):
                b,c = u.reg_read(ARG[1]),u.reg_read(ARG[2])
                check(c<0x200000,"copy size")
                if c:
                    self.write(a,bytes([b&255])*c if name=="memset" else bytes(u.mem_read(b,c)))
                value = a
            elif name=="strlen":
                while self.get(a+value,1):
                    value += 1
                    check(value<1024,"string")
            else:
                check(name in ("_ZdaPv","_ZdlPv","__cxa_guard_release","__cxa_atexit"),
                      "unexpected import",name)
        self.imports[name] += 1
        sp = u.reg_read(X.UC_X86_REG_RSP)
        u.reg_write(X.UC_X86_REG_RAX,value)
        u.reg_write(X.UC_X86_REG_RSP,sp+8)
        u.reg_write(X.UC_X86_REG_RIP,self.get(sp))

    def watch(self,pc,fn):
        self.hooks.append(self.uc.hook_add(U.UC_HOOK_CODE,fn,begin=BASE+pc,end=BASE+pc))

    def run(self,start,stop):
        self.uc.emu_start(BASE+start,stop,count=1000000)
        check(self.uc.reg_read(X.UC_X86_REG_RIP)==stop,"early stop",hex(start))

    def call(self,start,*args):
        u = self.uc
        u.context_restore(self.old)
        for reg,value in zip(ARG,args):
            u.reg_write(reg,value&0xffffffffffffffff)
        sp = TOP-0x10008
        self.write(sp,q(STOP))
        u.reg_write(X.UC_X86_REG_RSP,sp)
        self.run(start,STOP)
        return u.reg_read(X.UC_X86_REG_RAX)


class Events(Guest):
    def __init__(self,data):
        super().__init__(data)
        for a in (0x4CC3F78,0x47D5BCC,0x4CC3F79,0x4CC3F7B,0x551B5C0,0x551B2C0):
            self.write(BASE+a,b"\0")
        for a in (0x551D908,0x47C7B40,0x551B650,0x4ACF6A0):
            self.write(BASE+a,b"\1")
        self.write(BASE+0x4CC4330,q(0))
        self.write(TLS-0x80F0,b"\1")
        self.write(TLS-0x80F8,b"\1")
        check(self.call(0x3505960)==1,"thread gate")
        self.write(BASE+0x4ACF698,q(self.alloc(0x900)))
        self.write(BASE+0x4AC2E50,q(self.alloc(0x990)))
        self.false = self.alloc(0x60)
        country = self.alloc(0x3610)
        for slot in (0x10,0x58):
            self.write(self.false+slot,q(BASE+0xA401F0))
        self.write(country,q(self.false))
        self.write(BASE+0x4AC32C8,q(country))
        mgr,action,db,namespace,entry,event = (self.alloc(n) for n in (256,176,384,24,64,0x780))
        self.write(BASE+0x4AC7C98,q(mgr))
        self.write(mgr+0x70,q(action))
        self.vector(action+0xA0,[1],4)
        self.write(BASE+0x4AC7AD8,q(db))
        self.write(db+0x78,q(namespace))
        self.write(db+0x84,pack(1))
        self.vector(namespace+8,[0,entry])
        self.write(entry,q(event))
        self.event = event
        self.write(event+8,pack(1))
        self.write(event+0x20,q(event+0x30,6)+b"demo.1\0")
        self.write(event+0x6AF,b"\1")
        self.effects,self.chances,self.nodes = {},[],{}
        self.write(event+0x5F0,q(self.option(1)))
        self.options = [self.option(i) for i in range(2,6)]
        self.vector(event+0x628,self.options,16)
        self.write(event+0x5D0,q(self.option(6)))
        self.leaves = []
        for i,option in enumerate(self.options):
            for offset,role in ((0x160,"trigger"),(0x2F0,"allow")):
                root = option+offset
                check(self.get(root)==BASE+ROOT,"unexpected root")
                self.nodes[root] = f"{role}{i}"
            # Always-false OR head, adjustable second child, false
            # fallback if the second child fails. A final AND
            # child makes short-circuit order externally distinguishable.
            first = self.node(ALWAYS,f"first{i}")
            second = self.node(ALWAYS,f"second{i}",True)
            last = self.node(ALWAYS,f"last{i}")
            tail = self.node(ALWAYS,f"tail{i}",True)
            group = self.node(OR,f"or{i}")
            self.vector(group+0x78,[first,second,last])
            self.vector(option+0x160+0x78,[group,tail])
            self.leaves.append((first,second,last,tail))
        self.saved = self.cursor
        for pc in (*STAGES,0x124AE10,0x2D753C0,0x2D83EC0,0x28C6F20,0x28C6F76,
                   0xBB5101,0x16B3F30,
                   0x1698700,0x2F018C0,0x3497A10,0x3497A4E,0x3497A90,0x3497AD3):
            self.watch(pc,self.observe)
        for a in (GLOBAL,MIRROR-4):
            self.hooks.append(self.uc.hook_add(U.UC_HOOK_MEM_WRITE,self.store,begin=a,end=a+7))

    def store(self,u,kind,ptr,size,value,user):
        self.log.append(("write",hex(u.reg_read(X.UC_X86_REG_RIP)-BASE),
                         hex(ptr-BASE),size,value&((1<<(8*size))-1)))

    def node(self,vt,name,truth=False):
        ptr = self.alloc(0x220)
        self.write(ptr,q(BASE+vt))
        self.write(ptr+0x210,bytes([truth]))
        self.nodes[ptr] = name
        return ptr

    def vector(self,address,items,stride=8):
        buf = self.alloc(len(items)*stride)
        self.write(address,q(buf)+pack(len(items),len(items)))
        for i,item in enumerate(items):
            self.write(buf+i*stride,pack(item) if stride==4 else q(item))

    def option(self,ident):
        obj = self.alloc(0x4D0)
        self.call(0x16B9490,obj,0)
        check(self.call(0x16BA880,obj,0)==100000,"option weight")
        parent,child = self.alloc(0x500),self.alloc(0x500)
        for effect,label in ((parent,ident),(child,ident+10)):
            self.write(effect,q(BASE+0x46A6560))
            self.effects[effect] = label
        self.vector(obj+0x70,[parent])
        self.vector(parent+0x10,[child])
        self.chances.append(parent+0x480)
        return obj

    def observe(self,u,ip,size,user):
        pc = ip-BASE
        ptr = u.reg_read(ARG[0])
        if pc in STAGES:
            self.visits[STAGES[pc]] += 1
        elif pc in (0x124AE10,0x2D753C0,0x2D83EC0):
            self.log.append(("predicate",self.nodes.get(ptr,hex(self.get(ptr)-BASE)),
                             self.get(ptr+0x210,1) if pc==0x2D83EC0 else None))
        elif pc==0x1698700:
            self.selected = u.reg_read(X.UC_X86_REG_EDX)
            self.log.append(("select",self.selected))
        elif pc==0x28C6F20:
            self.ident = self.effects[ptr]
            self.receiver = u.reg_read(ARG[1])+0x68
            self.trace.append(self.ident)
            self.log.append(("effect",self.ident))
        elif pc==0x28C6F76:
            chance = u.reg_read(X.UC_X86_REG_EAX)
            roll = u.reg_read(X.UC_X86_REG_EBX)
            chance -= (chance>>31)<<32
            check(self.last%100==roll,"chance remainder")
            self.log.append(("compare",self.ident,roll,chance,int(roll<chance)))
        elif pc==0x2F018C0:
            self.trace.append(u.reg_read(X.UC_X86_REG_ESI))
        elif pc in (0xBB5101,0x16B3F30):
            site = 6838 if pc==0xBB5101 else 1135
            result = u.reg_read(X.UC_X86_REG_EAX)
            check(self.trace[-1]==site and result==self.global_draws[-1],"global return")
            count,stream = self.state(GLOBAL)
            check(self.state(MIRROR-4)==(stream,count),"mirror at return")
            self.log.append(("return",site,result,count))
        elif pc in (0x3497A10,0x3497A90):
            before,stream = self.state(ptr)
            kind = "global" if ptr==GLOBAL else "seed" if pc==0x3497A10 else "scope"
            if kind=="scope":
                check(self.receiver==ptr,"effect RNG receiver")
            self.started = (ptr,kind,before,stream)
        else:
            address,kind,before,stream = self.started
            check(ptr==address and self.state(ptr)==((before+1)&MASK,stream),"counter update")
            self.last = u.reg_read(X.UC_X86_REG_EAX)
            expected = word(before,stream)&(MASK if kind=="seed" else 0x7fffffff)
            check(self.last==expected,"draw result")
            self.log.append((kind,before,stream,self.last))
            if kind=="global":
                self.global_draws.append(self.last)

    def event_run(self,vector):
        counter,stream,count,fail,deny,exclusive,dialog,*values = vector
        self.cursor = self.saved
        self.log,self.trace,self.global_draws = [],[],[]
        self.visits = Counter()
        self.selected = -1
        self.write(self.event+0x634,pack(count))
        for i,ptr in enumerate(self.options):
            self.write(ptr+0x20,q(values[i]))
            self.write(ptr+0x160,q(BASE+ROOT))
            self.write(self.leaves[i][1]+0x210,bytes([int(not ((fail>>i)&1))]))
            self.write(ptr+0x2F0,q(self.false if deny>>i&1 else BASE+ROOT))
            self.write(ptr+0x4B3,bytes([(dialog>>i)&1,(exclusive>>i)&1]))
        for a,chance in zip(self.chances,[values[4]]+[values[5]]*4+[values[6]],strict=True):
            self.write(a,pack(chance))
        self.write(GLOBAL,pack(counter,stream))
        self.write(MIRROR-4,pack(stream,counter))
        self.uc.context_restore(self.old)
        self.uc.reg_write(X.UC_X86_REG_RSP,TOP-0x90000)
        self.uc.reg_write(X.UC_X86_REG_RBP,FRAME)
        self.run(0xBB50F0,BASE+0xBB512A)
        after,same = self.state(GLOBAL)
        local,other = self.state(SCOPE)
        check(same==stream and other==0 and self.state(MIRROR-4)==(same,after),"mirror mismatch")
        check(after==(counter+len(self.global_draws))&MASK,"unobserved global draws")
        check(1<=len(self.global_draws)<=2,"event global draw count")
        seed = self.global_draws[0]
        choice = self.global_draws[1] if len(self.global_draws)==2 else -1
        # Peek at the next result without issuing another global draw.
        following = self.call(0x3497A50,GLOBAL)&0x7fffffff
        check(self.state(GLOBAL)==(after,same) and
              following==word(after,same)&0x7fffffff,"peek mismatch")
        result = (seed,choice,self.selected,after,after,local,following,len(self.trace),*self.trace)
        return result,tuple(self.log),dict(self.visits)
