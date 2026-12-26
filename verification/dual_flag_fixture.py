"""Mixed flag observations on an already registered, independently supplied row.

The merge and parser use separate modifier buffers. Only issue/publication
placement is modeled. Object creation with such an input at this time in a
campaign is a precondition, not inferred from the synthetic sequence.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from unicorn import x86_const as X

if __package__:
    from . import ideology_values as iv, marker_visibility as mv
    from . import ordered_delta as od, script_flag as sf
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import ideology_values as iv, marker_visibility as mv
    import ordered_delta as od, script_flag as sf

o,check = iv.obs,od.check
PARSED,IDENTS,VALUES = (o.ARENA+i for i in (0xd000,0xd400,0xd480))


def merge(m,key,pause=False):
    u = m.u
    sf.vector(u,o.RESULT,o.KEY_OUT,o.ROW_OUT)
    sf.vector(u,o.SOURCE,o.KEY,o.ROW)
    u.mem_write(o.SOURCE+28,iv.i32(1))
    u.mem_write(o.SOURCE+68,iv.i32(1))
    u.mem_write(o.KEY,iv.i32(key))
    u.mem_write(o.ROW,struct.pack("<qII",5000,key,0))
    m.accesses.clear()
    args = o.RESULT,o.SOURCE,0,100000,0xffffffff,0
    if pause:
        for reg,value in zip(o.REGS,args,strict=True):
            u.reg_write(reg,value)
        u.mem_write(o.STACK,o.q(o.RETURN))
        u.reg_write(X.UC_X86_REG_RSP,o.STACK)
        m.stop = o.BASE+mv.SITES[100000][1]
        u.emu_start(o.BASE+0xa37c90,o.RETURN,count=10000)
        check(u.reg_read(X.UC_X86_REG_RIP)==m.stop,"marker continuation")
        m.stop = None
    else:
        m.invoke(0xa37c90,*args)
    check(u.mem_read(o.ROW_OUT,12)==struct.pack("<qI",5000,key),"merge amount")
    return mv.capture(u,m.accesses)


def parser(m,key):
    u = m.u
    sf.vector(u,PARSED,IDENTS,VALUES)
    m.amount = 5000
    m.accesses.clear()
    result = m.invoke(0xa25a50,PARSED,o.ARENA+0x1000,iv.TOKENS[key-597])
    check(result&255==1 and m.amount is None and u.mem_read(IDENTS,4)==iv.i32(key),
          "token read")
    event, = mv.capture(u,m.accesses)
    return event


def sample(data,key):
    m = iv.Definitions(data)
    u = m.u
    m.register()
    word = mv.word(key)
    first, = merge(m,key)
    pending = merge(m,key,pause=True)
    check(u.mem_read(word,4)==iv.i32(0x20000007),"unexpected hit state")
    stores = m.clear()
    for record in pending:
        record.replay(u)
    m.accesses.clear()
    u.emu_start(u.reg_read(X.UC_X86_REG_RIP),o.RETURN,count=2000)
    check(u.reg_read(X.UC_X86_REG_RIP)==o.RETURN and u.reg_read(X.UC_X86_REG_RSP)==o.STACK+8
          and not m.accesses,"merge return")
    parsed = parser(m,key)
    u.mem_write(o.OPTIONS+0x10,o.q(100000))
    u.mem_write(o.OPTIONS+0x30,o.q(o.OPTIONS+0x40,0))
    text = m.rendered(key)
    return dict(first=first.report(),pending=[e.report() for e in pending],
                clear=stores[key-597].report(),parsed=parsed.report(),
                word=hex(mv.number(u.mem_read(word,4))),text_sha256=sha256(text).hexdigest())
