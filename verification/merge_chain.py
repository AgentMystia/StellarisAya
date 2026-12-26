"""Conditional observations from the two native merge callers.

Use the image's actual bindings and a synthetic trigger with no children,
one policy-sized row and a unit factor. Run two genuine clear blocks with
a controlled publication order. No timing assumption, live game or file
mutation. Entry into a clear block remains an explicit external premise.
"""
import io
import json
from pathlib import Path
import struct
import sys

import unicorn as U
from unicorn import x86_const as X
from elftools.elf.elffile import ELFFile

if __package__:
    from . import ideology_values as iv, marker_visibility as mv
    from .merge_sources import CATEGORIES,names,digest,require,dis,take
    from . import stack_argument
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import ideology_values as iv, marker_visibility as mv
    from merge_sources import CATEGORIES,names,digest,require,dis,take
    import stack_argument

o = iv.obs
BULK,DIRECT = 0x12546A0,0x1254AD0
CLEAR = {BULK:0xD4D42C,DIRECT:0xD50580}
TRIGGER = 0x456AC28
METHODS = {0x10:0x1248F30,0x20:0x124AE10,0x78:0xA75560,0xC0:0x1249A50}
OBJ,CONTEXT = o.ARENA+0x9000,o.ARENA+0xC000
WATCH = (0x1248F8B,0x1248F9E,0x1254C01,0x12547B8,0x1263E3B,0xA37C90,0xA37FC0)


def replay_names(data):
    """Independent native replay of all named slots, plus a shadowed name."""
    slots = names(data)
    m = iv.Definitions(data)
    regs = m.register()
    require([v["category"] for v in regs]==list(map(hex,CATEGORIES)),"different row categories")
    u = m.u
    registry,table,arena = (o.ARENA+k for k in (0x8100,0x9000,0xA000))
    live = m.alloc.copy()
    first = {}
    order = list(reversed(list(slots.items())))+[next(iter(slots.items()))]
    for j,(offset,name) in enumerate(order):
        ptr = arena+j*0x180
        text = o.ARENA+0x18000+64*j
        require(0<len(name)<64,"name length")
        first.setdefault(offset,ptr)
        u.mem_write(ptr,o.q(o.BASE+iv.STATIC_VT))
        u.mem_write(ptr+0x20,o.q(text,len(name),63))
        u.mem_write(text,name.encode()+bytes(1))
        u.mem_write(table+8*j,o.q(ptr))
    u.mem_write(registry+0x40,o.q(table,len(order)*(1+(1<<32))))
    u.mem_write(o.BASE+iv.REGISTRY,o.q(registry))
    u.reg_write(X.UC_X86_REG_RSP,o.STACK-0x178)
    u.reg_write(X.UC_X86_REG_RBX,registry)
    m.calls.clear()
    u.emu_start(o.BASE+0x118D3F7,o.BASE+0x118DEDB,count=450000)
    require(u.reg_read(X.UC_X86_REG_RIP)==o.BASE+0x118DEDB and m.alloc==live,"binding did not finish")
    require(all(u.mem_read(registry+q,8)==o.q(ptr) for q,ptr in first.items()),"wrong named object")
    require(m.calls["bcmp"]==len(slots)*(len(slots)+1)//2,"lookup missed its first match")
    return dict(slots=len(slots),records=len(order),duplicate=hex(order[-1][0]),
                comparisons=m.calls["bcmp"],categories=[v["category"] for v in regs])


def machine(data,repair=None,*,factory=iv.Definitions):
    m = factory(data)
    u = m.u
    if repair is not None:
        # Only in guest memory and before executing either translated block.
        for pc in (0xA37D66,0xA380F9):
            require(data[pc]==0xe9 and repair[pc]==0x81,"unexpected marker selection")
            u.mem_write(o.BASE+pc,repair[pc:pc+11])
    for page in (0x456A000,0x551B000):
        u.mem_map(o.BASE+page,4096,U.UC_PROT_READ)
    for offset,target in METHODS.items():
        at = TRIGGER+offset
        require(struct.unpack_from("<Q",data,at-4096)[0]==target,"trigger binding")
        u.mem_write(o.BASE+at,o.q(o.BASE+target))
    for pc in WATCH:
        u.hook_add(U.UC_HOOK_CODE,m.visit,begin=o.BASE+pc,end=o.BASE+pc)
    return m


def clear(m,at):
    # Only the table load and three AND instructions of the chosen caller.
    u = m.u
    before = u.mem_read(o.ARENA,0x40000)
    ctx = u.context_save()
    m.accesses.clear()
    u.reg_write(X.UC_X86_REG_RSP,mv.CLEAR_SP)
    u.emu_start(o.BASE+at-7,o.BASE+at+21,count=8)
    require(u.reg_read(X.UC_X86_REG_RIP)==o.BASE+at+21,"clear exit")
    u.context_restore(ctx)
    stores = [v for v in m.accesses if v.written is not None]
    require([(v.pc,v.address,len(v.written)) for v in stores]==
            [(at+7*k,mv.word(index),4 if k==0 else 1) for k,index in enumerate(o.ROWS)],"clear slots")
    for event in stores:
        start = event.address-o.ARENA
        end = start+len(event.before)
        require(before[start:end]==event.before,"clear input")
        before[start] &= ~4
        require(before[start:end]==event.written,"clear output")
    require(u.mem_read(o.ARENA,0x40000)==before,"unrelated clear store")
    m.accesses.clear()


def enter(m,entry,index,filtered,writing,already,before_clear=None):
    m.register()
    for row in (*[q for q in o.ROWS if q!=index],index):
        m.reader(row,5000,0xffffffff)
    u = m.u
    u.mem_write(OBJ+0x520,bytes(u.mem_read(o.SOURCE,0xf0)))
    u.mem_write(OBJ+0x520,o.q(o.BASE+iv.BODY_VT))
    u.mem_write(OBJ+0x6D8,o.q(o.BASE+TRIGGER))
    u.mem_write(OBJ+0xD8+0x3C8,o.q(100000))
    require(all(u.mem_read(mv.word(q),4)==iv.i32(o.INITIAL) for q in o.ROWS),"starting flags")
    if before_clear is not None:
        before_clear(m,index)
    if already:
        clear(m,CLEAR[entry])
    args = [OBJ,o.RESULT,CONTEXT,100000] if entry==DIRECT else [OBJ,o.RESULT,0,CONTEXT,100000]
    for reg,val in zip(o.REGS,args):
        u.reg_write(reg,val)
    u.reg_write(X.UC_X86_REG_RSP,o.STACK)
    u.mem_write(o.STACK,o.q(o.RETURN))
    m.accesses.clear()
    m.paths.clear()
    marker,stop = mv.SITES[100000 if entry==BULK else 200000]
    m.stop = o.BASE+stop
    u.emu_start(o.BASE+entry,o.RETURN,count=3000)
    expected = [0x1457000]+([] if filtered else [0x1248F8B])+[0x1248F9E,0x1263E3B]
    expected += [0x12547B8,0xA37C90,0x1457000] if entry==BULK else [0x1254C01,0xA37FC0]
    require(m.paths==expected+[marker] and u.reg_read(X.UC_X86_REG_RIP)==m.stop,
            "wrong merge path",m.paths)
    m.stop = None
    pending = mv.capture(u,m.accesses)
    word = iv.i32(o.INITIAL if not already else o.INITIAL&~4)
    require(len(pending)==int(writing) and m.accesses[0].address==mv.word(index)
            and m.accesses[0].before==word and all(v.written==word for v in pending),"wrong marker")
    require(u.mem_read(o.ROW_OUT,12)==struct.pack("<qI",5000,index),"unit input changed")
    return pending


def pair(m,entry,index,filtered,writing,already=False,*,before_clear=None):
    pending = enter(m,entry,index,filtered,writing,already,before_clear)
    u = m.u
    snapshot = bytes(u.mem_read(o.ARENA,0x40000))
    alloc,cursor,ctx = dict(m.alloc),m.end,u.context_save()
    result = []
    for late in (False,True):
        u.mem_write(o.ARENA,snapshot)
        u.context_restore(ctx)
        m.alloc,m.end = alloc.copy(),cursor
        if late:
            for event in pending:
                event.replay(u,private=True)
        clear(m,CLEAR[entry])
        if late:
            for event in pending:
                event.replay(u)
        u.emu_start(u.reg_read(X.UC_X86_REG_RIP),o.RETURN,count=2000)
        require(u.reg_read(X.UC_X86_REG_RIP)==o.RETURN and u.reg_read(X.UC_X86_REG_RSP)==o.STACK+8
                and not m.accesses,"outer return")
        result.append(m.rendered(index))
    expected = ("MOD_"+iv.KEYS[index-597].upper()+": "+chr(17)+"G+5%"+chr(17)+"!").encode()
    require(result==[expected,b"" if writing and not already else expected],"unexpected text")
    return dict(writes=len(pending),before=digest(result[0]),after=digest(result[1]))


def verify(stock,product):
    # The constructor/slot provenance checks include the concrete lookup
    # bindings. Check the extra getter in both dynamic relocation tables.
    stack_argument.verify(stock,product)
    for data in (stock,product):
        elf = ELFFile(io.BytesIO(data))
        getter = [(kind,target) for at,kind,target in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
                  if at==TRIGGER+0x78]
        require(getter==[(8,METHODS[0x78])],"getter relocation")
        take(dis,data,METHODS[0x78],"xor eax, eax","ret")
    lookup = replay_names(stock)
    require(lookup==replay_names(product),"different registry selection")
    cases = {}
    for label,data,repair in (("stock",stock,None),("v9",product,None),("restored",product,stock)):
        m = machine(data,repair)
        cases[label] = {hex(entry):[pair(m,entry,n,label!="stock",label!="v9") for n in o.ROWS]
                        for entry in (BULK,DIRECT)}
        for entry in (BULK,DIRECT):
            control = pair(m,entry,597,label!="stock",label!="v9",already=True)
            require(control["before"]==control["after"],"ineffective clear distinguished")
        del m
    require(cases["stock"]==cases["restored"],"marker restoration")
    return dict(images=list(map(digest,(stock,product))),bindings=lookup,
                blocks={hex(k):hex(v) for k,v in CLEAR.items()},amount=5000,scale=100000,
                rows=list(o.ROWS),cases=cases,repeated_clear_control=597,
                scope="Synthetic receiver, registered definitions, empty trigger, fixed parser input and "
                      "substituted library/storage calls. Two native clear blocks run on a separate "
                      "context, without assuming either enclosing caller can actually overlap this "
                      "merge. Only marker publication is delayed. Restoration affects guest memory only.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
