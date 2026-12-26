"""A retained parser marker can reverse the direction of text divergence.

Only emulated and separately scheduled native events. A comparison policy
selects between the two existing guest branches by the incoming row offset.
No new executable, no timing experiment and no claim of live concurrency.
"""
import json
from pathlib import Path
import struct
import sys

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from . import merge_chain as chain, marker_order, script_flag, merge_sources
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import merge_chain as chain, marker_order, script_flag, merge_sources

iv,mv,o = chain.iv,chain.mv,chain.o
require,digest = chain.require,chain.digest
PARSER = 0xA25BEF
PRIVATE,KEY,ROW,SP = (o.ARENA+k for k in (0xD000,0xD400,0xD480,0x33FF8))
BINDINGS = {0x5910F00:X.UC_X86_REG_RCX,0x5910F40:X.UC_X86_REG_RAX}


def protected(offset):
    return 597*176<=offset<=599*176


def machine(data):
    m = chain.machine(data)
    m.u.hook_add(U.UC_HOOK_CODE,m.pause,begin=o.BASE+0xA25BFB,end=o.BASE+0xA25BFB)
    return m


def route(m):
    """Emulate an offset-only decision before TEST. Never read the flag here."""
    choices = []
    def select(vm,addr,size,user):
        pc = addr-o.BASE
        offset = vm.reg_read(BINDINGS[pc])
        require(offset%176==0 and offset<607*176,"unexpected row offset")
        marker = protected(offset)
        choices.append((pc,offset,marker))
        if marker:
            vm.reg_write(X.UC_X86_REG_RIP,addr+17)
    for pc in BINDINGS:
        m.u.hook_add(U.UC_HOOK_CODE,select,begin=o.BASE+pc,end=o.BASE+pc)
    return choices


def parser(m,index):
    """Issue K into its own frame before the other context clears the row."""
    u = m.u
    outer = u.context_save()
    script_flag.vector(u,PRIVATE,KEY,ROW)
    u.reg_write(X.UC_X86_REG_RSP,SP)
    u.mem_write(SP,o.q(o.RETURN))
    m.amount = 5000
    for reg,val in zip(o.REGS,(PRIVATE,o.ARENA+0x1000,iv.TOKENS[index-597],0,0,0),strict=True):
        u.reg_write(reg,val)
    m.accesses.clear()
    m.stop = o.BASE+0xA25BFB
    u.emu_start(o.BASE+0xA25A50,o.RETURN,count=10000)
    m.stop = None
    require(u.reg_read(X.UC_X86_REG_RIP)==o.BASE+0xA25BFB and m.amount is None and
            u.mem_read(ROW,12)==struct.pack("<qI",5000,index),"parser not at end of marker")
    event, = mv.capture(u,m.accesses)
    require(event==mv.Access(PARSER,mv.word(index),iv.i32(o.INITIAL),iv.i32(o.INITIAL)),
            "retained marker payload")
    state = u.context_save()
    u.context_restore(outer)
    return state,event


def publish_parser(m,state,event):
    u = m.u
    outer = u.context_save()
    event.replay(u)
    u.context_restore(state)
    m.accesses.clear()
    u.emu_start(u.reg_read(X.UC_X86_REG_RIP),o.RETURN,count=40)
    require(u.reg_read(X.UC_X86_REG_RIP)==o.RETURN and u.reg_read(X.UC_X86_REG_RSP)==SP+8 and
            u.reg_read(X.UC_X86_REG_AL)==1 and not m.accesses,"retained return")
    u.context_restore(outer)


def reverse(m,entry,index,filtered,writing):
    saved = []
    pending = chain.enter(m,entry,index,filtered,writing,True,
                          lambda vm,q:saved.append(parser(vm,q)))
    u = m.u
    require(u.mem_read(mv.word(index),4)==iv.i32(o.INITIAL&~4),"H must see the cleared word")
    state,event = saved.pop()
    publish_parser(m,state,event)
    require(u.mem_read(mv.word(index),4)==iv.i32(o.INITIAL),"K failed to restore bit 2")
    for hit in pending:
        require(hit.written==iv.i32(o.INITIAL&~4),"stale H did not carry zero")
        hit.replay(u)
    m.accesses.clear()
    u.emu_start(u.reg_read(X.UC_X86_REG_RIP),o.RETURN,count=2000)
    require(u.reg_read(X.UC_X86_REG_RIP)==o.RETURN and u.reg_read(X.UC_X86_REG_RSP)==o.STACK+8 and
            not m.accesses,"outer merge did not return")
    value = mv.number(u.mem_read(mv.word(index),4))
    rendered = m.rendered(index)
    expected = ("MOD_"+iv.KEYS[index-597].upper()+": "+chr(17)+"G+5%"+chr(17)+"!").encode()
    require(rendered==(expected if writing else b""),"unexpected reversed output")
    return dict(published_word=hex(value),visible=bool(rendered),text=digest(rendered))


def matched_order(index):
    # A single clear to this word, in the same projected thread as H/R.
    clear = "W" if index==597 else "B"
    order = "k c c+ h k+ h+ r".split()
    graph = marker_order.History([[("k","K")],[("c",clear),("h","H"),("r","R")]],
                                 list(zip(order,order[1:])))
    require(graph.witness()==order,"wrong paired schedule")
    return [hex(row[0]) for row in graph.replay(order)]


def verify(stock,product):
    merge_sources.gates(stock,product)
    results = {}
    for label,data in (("stock",stock),("v9",product),("guard_model",product)):
        m = machine(data)
        selected = route(m) if label=="guard_model" else []
        pairs = {}
        for entry in (chain.BULK,chain.DIRECT):
            rows = {}
            for index in o.ROWS:
                before = len(selected)
                result = reverse(m,entry,index,label!="stock",label!="v9")
                if label=="guard_model":
                    thunk = 0x5910F00 if entry==chain.BULK else 0x5910F40
                    require(selected[before:]==[(thunk,index*176,True)],"wrong protected row")
                    # Also replay the original direction: a marker that captures
                    # one before the clear and publishes after it.
                    normal = chain.pair(m,entry,index,True,True)
                    require(normal["after"]==digest(b"") and normal["before"]==result["text"],
                            "guard missed forward direction")
                rows[str(index)] = result
            pairs[hex(entry)] = rows
        results[label] = pairs
        del m
    require(results["stock"]==results["guard_model"],"guard did not restore the original")
    for q in o.ROWS:
        pair = matched_order(q)
        for entry in (chain.BULK,chain.DIRECT):
            require([results[k][hex(entry)][str(q)]["published_word"] for k in ("stock","v9")]==pair,
                    "disagreement with graph replay")
    # This policy must leave an unrelated row on the v9 path. It cannot
    # cure a difference observable through bit 8 on an unprotected row.
    decisions = []
    def observe(m):
        decisions.append(route(m))
    control = script_flag.run(product,policy=observe)
    require(decisions==[[(0x5910F40,script_flag.ROW*176,False)]*2] and
            not control["writes"] and control["after"]["word"]=="0x20000102",
            "wrong route outside protected rows")
    return dict(images=[digest(stock),digest(product)],retained=hex(PARSER),
                order="K C C+ H K+ H+ R",cases=results,unprotected_control=control,
                scope="Controlled initial definition, fixed parser input, private frames, ordinary "
                      "returns and modeled publication. Only the three-row guard is emulated as "
                      "a routing choice. No patch, no other-row conclusion or live overlap claim.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
