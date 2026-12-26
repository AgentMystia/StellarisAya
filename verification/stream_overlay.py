"""Observers at real store boundaries, including a draw on a future source ID.

Deliberate mixed-type controls, not recovered game schedules. The external
observer runs the image's actual RNG in a second isolated CPU. Only the
specified bytes cross the boundary. The main guest never calls this RNG.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unicorn as uc

if __package__:
    from . import random_event_fixture as rng
    from . import ordered_copy, ordered_delta
    from .blocks import Guest, B, SP, END, HEAP, q
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import random_event_fixture as rng
    import ordered_copy, ordered_delta
    from blocks import Guest, B, SP, END, HEAP, q

check = ordered_delta.check
DEST = END+0x1000
KEYS = DEST+0x200
ROWS = DEST+0x300
SOURCE = DEST+0x600
TABLE = HEAP+0x10000
STATE = rng.HEAP+0x8000
DRAW, LOOK = 0x3497A90,0x3497A50


def put(g, addr, fmt, *args):
    g.uc.mem_write(addr,struct.pack("<"+fmt,*args))


def read(g, addr, n=4):
    return int.from_bytes(g.uc.mem_read(addr,n),"little")


def observer(g, engine, address, *, live=False):
    """Take one word on a private copy or advance an explicitly shared counter."""
    snapshot = bytes(g.uc.mem_read(address,8))
    before,stream = struct.unpack("<II",snapshot)
    engine.write(STATE,snapshot)
    peek = engine.call(LOOK,STATE)
    check(engine.get(STATE) == int.from_bytes(snapshot,"little"), "peek wrote state")
    value = engine.call(DRAW,STATE)
    end = (before+1)&0xffffffff
    check(value == (peek&0x7fffffff) and engine.state(STATE)==(end,stream),
          "draw and peek disagree")
    if live:
        # The checked i31 routine stores just the counter, not the stream.
        g.uc.mem_write(address,struct.pack("<I",end))
    check(not engine.imports,"unexpected RNG import")
    return dict(counter=before,stream=stream,word=value,percent=value%100,advance=live)


def fixture(image, start, end):
    g = Guest(image)
    g.enter = B+start
    g.exits = [B+end]
    g.uc.ctl_set_exits(g.exits)
    put(g,DEST+16,"QII",KEYS,8,0)
    put(g,DEST+56,"QII",ROWS,8,0)
    return g


def first_store(g, address, callback):
    """Wait for the next instruction, never split one emulated store."""
    log = []
    def write(vm,mode,addr,width,value,unused):
        if not log:
            check(addr==address, "unexpected partial trigger")
            log.append({"store_width":width})
    def after(vm,pc,size,unused):
        if log and "result" not in log[0]:
            log[0]["result"] = callback()
    g.uc.hook_add(uc.UC_HOOK_MEM_WRITE,write,begin=address,end=address+3)
    g.uc.hook_add(uc.UC_HOOK_CODE,after)
    return log


def padding(image, engine):
    # The destination is allocated and its length is still zero. Probe the
    # future ID and padding together. No changes are made to guest memory.
    g = fixture(image,0xA37D20,0xA37D51)
    put(g,SP+0x48,"QQ",DEST+48,DEST+8)
    put(g,SP+0x18,"I",2)
    put(g,SOURCE,"QII",5000,2,0)
    put(g,ROWS,"QII",0,0,0x12345678)
    def observe():
        check(read(g,DEST+68)==0 and read(g,ROWS+8)==2,"wrong row boundary")
        return observer(g,engine,ROWS+8)
    log = first_store(g,ROWS+8,observe)
    g.run(dict(rsp=SP,r12=DEST,r14=SOURCE,rsi=0))
    check(len(log)==1 and read(g,DEST+68)==1 and read(g,ROWS+8,8)==2,"wrong padding exit")
    return dict(**log[0],final=observer(g,engine,ROWS+8),
                memory=sha256(g.uc.mem_read(DEST,0x400)).hexdigest())


def copy(image, engine, intervene, *, size=4, paths=None):
    g = fixture(image,ordered_copy.ENTRY,ordered_copy.EXIT)
    src = HEAP+0x100
    g.uc.mem_map(B+0x47c7000,4096,uc.UC_PROT_READ)
    g.uc.mem_write(B+0x47c7538,q(TABLE))
    put(g,SP+0x38,"QQ",DEST+48,DEST+8)
    put(g,src+56,"Q",SOURCE)
    for j,key in enumerate((1,2,4,5,1,2,4,5)[:size]):
        put(g,SOURCE+j*16,"QII",10+key,key,7)
    for key in range(1,6):
        put(g,TABLE+176*key+156,"I",int(key!=3))
    def observe():
        check(read(g,DEST+68)==0,"records published before keys")
        return dict(keys=read(g,DEST+28), draw=observer(g,engine,SOURCE+24,live=intervene))
    log = first_store(g,DEST+28,observe)
    exits = []
    if paths:
        for label in ("slow", "done"):
            pc = B + int(paths[label], 16)
            g.uc.hook_add(uc.UC_HOOK_CODE, lambda vm, at, width, tag: exits.append(tag),
                          label, begin=pc, end=pc)
    g.run(dict(rsp=SP,rax=TABLE,rbp=DEST,r14=src,r12=size,r15=0xffffffff,rbx=0,rcx=100000))
    if paths:
        check(exits == (["done"] if size == 8 else ["slow"]), ("overlay exit", exits))
    n = read(g,DEST+28)
    check(n == read(g,DEST+68) and 2<=n<=size and len(log)==1,"wrong copy exit")
    keys = [read(g,KEYS+4*j) for j in range(n)]
    check(keys==[read(g,ROWS+16*j+8) for j in range(n)],"key/record disagreement")
    return dict(**log[0],keys=keys,source=read(g,SOURCE+24),next_word=observer(g,engine,ROWS+24))


def scenario(image):
    with rng.Guest(image) as engine:
        return dict(padding=padding(image,engine), quiet=copy(image,engine,False),
                    interleaved=copy(image,engine,True))


def verify(stock,v9,new,v11=False,paths=None):
    import patcher
    from patcher import ORDERED, ORIGINAL, RELEASE
    images = list(map(ordered_delta.digest,(stock,v9,new)))
    check(images==([ORIGINAL,RELEASE,ordered_delta.candidate_hash(v11)] if v11 else
                   [ordered_delta.blocks.patch.SHA,ordered_delta.V9,ordered_delta.CANDIDATE]),
          "unknown overlay inputs")
    a,b,c = [scenario(blob) for blob in (stock,v9,new)]
    check(a==c, "ordered boundary mismatch")
    left,right = a["padding"],b["padding"]
    check(left["memory"]==right["memory"] and left["final"]==right["final"] and
          left["store_width"]==4 and right["store_width"]==8 and
          left["result"]["word"]!=right["result"]["word"],"missing padding witness")
    check(a["quiet"]["keys"]==b["quiet"]["keys"]==[1,2,4,5],"different quiet copy")
    left,right = a["interleaved"],b["interleaved"]
    check(left["result"]["draw"] == right["result"]["draw"] and
          left["result"]["keys"] == 1 and right["result"]["keys"] == 4 and
          left["source"] == right["source"] == 3 and left["keys"]==[1,4,5] and
          right["keys"]==[1,2,4,5] and left["next_word"]["word"]!=right["next_word"]["word"],
          "missing interleaving control")
    if v11:
        with rng.Guest(stock) as ref, rng.Guest(new) as cand:
            for size in (4,8):
                for live in (False,True):
                    expected = copy(stock,ref,live,size=size)
                    actual = copy(new,cand,live,size=size,paths=paths)
                    check(actual == expected, ("overlay", size, live))
                    a[f"copy_{size}_live_{int(live)}"] = expected
    label = v11 if v11 in patcher.STACK_BUILDS else "v11" if v11 else "v10"
    return dict(images=images, **{"original_and_"+label: a},v9=b,
                scope="Artificial observer on ID and padding bytes as RNG state. Only the draw on "
                      "the second input during the interleaving updates guest memory. Unpublished "
                      "payload observation and mixed ownership have not been established in game.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
