"""Native observation of bit 8, independently of the ideology-row example.

A synthetic issuer marks an existing registered row. The actual parser
then accepts the matching token. Only publication of the captured same-
value write differs. The economic diagnostic is given a constructed ID
list. Neither the overlapping schedule nor this list is assumed reachable.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from . import ideology_values as iv, marker_visibility as mv
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import ideology_values as iv, marker_visibility as mv
    from root_flow import require, take

o = iv.obs
ROW, TOKEN, CATEGORY = 284,0x3847,0x1407C
ENTRY, RETURN = 0x15DDB40,0x15DDB90
ITEM, OBJ, ELEMENT = (o.ARENA+n for n in (0x8100,0x9000,0xC000))
ECON, IDS = o.ARENA+0xD000,o.ARENA+0xE000
FLAG = mv.word(ROW)
RIP,RSP = X.UC_X86_REG_RIP,X.UC_X86_REG_RSP


def register(m):
    u = m.u
    m.register()
    slot = o.ARRAY+ROW*176
    for n in (0,48,96):
        u.mem_write(slot+n+16,o.q(slot+n+32))
    sp = o.STACK-0x178
    u.reg_write(RSP,sp)
    u.reg_write(X.UC_X86_REG_R12,sp+0x28)
    u.emu_start(o.BASE+0xE909DA,o.BASE+0xE90A3F,count=6000)
    require(u.reg_read(RIP)==o.BASE+0xE90A3F and u.reg_read(RSP)==sp,"registration exit")
    ptr,n = struct.unpack("<QQ",u.mem_read(slot+16,16))
    require(n==len(b"MOD_MEGASTRUCTURE_BUILD_SPEED_ADD") and
            u.mem_read(ptr,n)==b"MOD_MEGASTRUCTURE_BUILD_SPEED_ADD","registered key")
    token,index,_,category,minimum,word = struct.unpack("<IIIIqI",u.mem_read(slot+144,28))
    require((token,index,category,minimum,word)==(TOKEN,ROW,CATEGORY,0,2),"registered fields")


def vector(u,obj,keys,rows):
    u.mem_write(obj,o.q(o.BASE+o.VT))
    u.mem_write(obj+0x10,o.q(keys,1))
    u.mem_write(obj+0x38,o.q(rows,1))
    u.mem_write(obj+0xac,iv.i32(0xffffffff))


def start(m,log):
    # One scalar source in the first loop of the real caller. A fresh
    # destination ensures insertion on both visits, even with the same key.
    u = m.u
    vector(u,o.RESULT,o.KEY_OUT,o.ROW_OUT)
    u.mem_write(OBJ+0x7e8,o.q(ITEM,1+(1<<32)))
    u.mem_write(ITEM,struct.pack("<qII",5000,ROW,0))
    u.reg_write(RSP,o.STACK)
    for reg,val in zip(o.REGS,(OBJ,0,o.RESULT,0,0,0),strict=True):
        u.reg_write(reg,val)
    log.clear()
    m.stop = o.BASE+0xA381AD
    u.emu_start(o.BASE+ENTRY,o.RETURN,count=2000)
    require(u.reg_read(RIP)==m.stop and u.mem_read(o.ROW_OUT,12)==struct.pack("<qI",5000,ROW),
            "scalar marker did not run")
    m.stop = None
    return mv.capture(u,log)


def resume(u):
    u.emu_start(u.reg_read(RIP),o.BASE+RETURN,count=64)
    require(u.reg_read(RIP)==o.BASE+RETURN,"scalar loop exit")


def parse(m,log):
    u = m.u
    ctx = u.context_save()
    u.reg_write(RSP,mv.CLEAR_SP)
    u.mem_write(mv.CLEAR_SP,o.q(o.RETURN))
    vector(u,o.SOURCE,o.KEY,o.ROW)
    m.amount = 5000
    for reg,val in zip(o.REGS,(o.SOURCE,o.ARENA+0x1000,TOKEN,0,0,0),strict=True):
        u.reg_write(reg,val)
    log.clear()
    u.emu_start(o.BASE+0xA25A50,o.RETURN,count=10000)
    require(u.reg_read(RIP)==o.RETURN and u.reg_read(RSP)==mv.CLEAR_SP+8 and m.amount is None
            and u.reg_read(X.UC_X86_REG_AL)==1 and u.mem_read(o.KEY,4)==iv.i32(ROW),
            "parser did not accept token")
    writes = [v for v in log if v.written is not None]
    require(writes==[mv.Access(0xA25BEF,FLAG,iv.i32(0x20000002),iv.i32(0x20000102))],
            "different parser write")
    u.context_restore(ctx)


def diagnostics(m,log):
    u = m.u
    # Stop before either the log construction or the normal epilogue.
    u.mem_write(IDS,iv.i32(ROW))
    u.mem_write(ECON+0xd8,o.q(IDS,1+(1<<32)))
    u.reg_write(o.REGS[0],ECON)
    u.reg_write(o.REGS[1],0)
    u.reg_write(RSP,o.STACK)
    log.clear()
    u.emu_start(o.BASE+0x2744620,o.RETURN,count=500)
    branch = u.reg_read(RIP)-o.BASE
    require(branch in (0x27446DD,0x27447E1) and len(log)==1 and log[0].pc==0x27446B7,
            "wrong diagnostic route")
    value = m.invoke(0x2744EA0,0,IDS)
    require(value==(2 if branch==0x27446DD else 0),"inconsistent usage classification")
    u.mem_write(IDS,iv.i32(607))
    require(m.invoke(0x2744EA0,0,IDS)==1,"sentinel classification")
    return dict(word=hex(mv.number(u.mem_read(FLAG,4))),diagnostic=hex(branch),leaf=value)


def run(data,stock=None,policy=None):
    m = iv.Definitions(data)
    u,log = m.u,[]
    if policy is not None:
        policy(m)
    if stock is not None:
        u.mem_write(o.BASE+0xA380F9,stock[0xA380F9:0xA38104])
    register(m)
    def capture(vm,kind,addr,size,value,user):
        written = (value&((1<<(8*size))-1)).to_bytes(size,"little") if kind==U.UC_MEM_WRITE else None
        log.append(mv.Access(vm.reg_read(RIP)-o.BASE,addr,bytes(vm.mem_read(addr,size)),written))
    u.hook_add(U.UC_HOOK_MEM_READ|U.UC_HOOK_MEM_WRITE,capture,begin=FLAG,end=FLAG+3)
    for pc in (0x27446DD,0x27447E1):
        u.hook_add(U.UC_HOOK_CODE,lambda vm,*args:vm.emu_stop(),begin=o.BASE+pc,end=o.BASE+pc)
    first = start(m,log)
    require(len(first)==1 and first[0].before==iv.i32(2) and first[0].written==iv.i32(0x20000002),
            "initial marking")
    resume(u)
    pending = start(m,log)
    require(len(pending)<=1 and all(e.before==e.written==iv.i32(0x20000002) for e in pending),
            "not an identical marker")
    snapshot,ctx = bytes(u.mem_read(o.ARENA,0x40000)),u.context_save()
    alloc,cursor = m.alloc.copy(),m.end
    results = {}
    for order in ("before","after"):
        u.mem_write(o.ARENA,snapshot)
        u.context_restore(ctx)
        m.alloc,m.end = alloc.copy(),cursor
        if order=="after":
            for event in pending:
                event.replay(u,private=True)
        parse(m,log)
        if order=="after":
            for event in pending:
                event.replay(u)
        log.clear()
        resume(u)
        require(not log,"additional marker")
        results[order] = diagnostics(m,log)
    return dict(writes=len(pending),**results)


def verify(stock,product):
    for image in (stock,product):
        take(mv.DIS,image,0x15DDB70,"mov rsi, qword ptr [r14 + 0x7e8]","add rsi, rbp",
             "mov edx, 0x186a0","mov rdi, r12","call 0xa37fc0","add rbp, 0x10",
             "cmp rbx, rbp","jne 0x15ddb70")
    original,revised,restored = run(stock),run(product),run(product,stock)
    require(original==restored and original["writes"]==1 and revised["writes"]==0,
            "guest repair did not restore the ordinary access")
    require(original["before"]==revised["before"]==revised["after"]
            and original["before"]["word"]=="0x20000102"
            and original["after"]["word"]=="0x20000002"
            and original["after"]["leaf"]==2,"unreproduced bit-8 condition")
    return dict(images=[hashlib.sha256(x).hexdigest() for x in (stock,product)],
                row=ROW,token=hex(TOKEN),category=hex(CATEGORY),initial=2,
                stock=original,v9=revised,restored=restored,
                scope="Preallocated native row, controlled value and caller inputs, modeled delayed "
                      "publication, constructed economic ID list. Execution stops before logging. "
                      "The leaf has no identified direct caller. No joint gameplay reachability claim.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(x).read_bytes() for x in sys.argv[1:])),indent=2))
