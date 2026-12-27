"""Keep the original 0x179 clamp and check the alternate 0xdd negative continuation."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import patch

import unicorn as uc

from . import blocks, serial_vectors as vectors, capacity_last_audit as last
from . import capacity_terminal_paths as terminal
from .register_machine import Arena, State, compare, inv, mismatches, walk, word
from .root_flow import require


cap, trial = last.cap,last.trial
CERT = last.CERT.with_name("capacity-negative.json")
RELAY,ADJUST = 0x14e7f58,0x14e7f53
DD = cap.SITES["dd"]
DD_START = last.prior.cases.START["dd"][0]
DD_ZERO,DD_NONZERO = 0x14e7e1e,0x14e7b75


def sources():
    files = (Path(__file__),last.CERT,last.parent.CERT)
    return {str(p.relative_to(last.prior.ROOT)):cap.build.digest(p.read_bytes()) for p in files}


def fragment(raw):
    require(cap.build.digest(raw)==cap.ORIGINAL,"source")
    hot = trial.SITE.head+16
    page = cap.page(raw,{hot:cap.rel(hot,trial.SITE.head,0x7b)+cap.rel(hot+2,RELAY,0x75),
                         ADJUST:cap.jump(ADJUST,0x14e7b6c),RELAY:cap.jump(RELAY,trial.SITE.dest)+bytes.fromhex("0f1f4000")})
    # T16 already checks the only incoming edges of the negative block.
    # The two dead padding locations are different; neither pad is on a path.
    t16,_ = last.parent.variant.fragment(raw)
    def piece(data,lo,hi):
        return data[lo-cap.ORIGIN:hi-cap.ORIGIN]
    require(piece(page,ADJUST,RELAY+5)==piece(t16,ADJUST,RELAY+5),"unexpected relocation")
    original = cap.page(raw,{})
    for start,end in ((cap.ORIGIN,hot),(trial.ZERO,ADJUST),(trial.TAIL,cap.STOP)):
        require(piece(page,start,end)==piece(original,start,end),"changed original continuation")
    return page


def negative(page):
    old = terminal.code_at(page,((0x14e7b6c,DD_NONZERO),(ADJUST,RELAY)))
    flags = compare("rax",word(0))
    del flags["af"]
    expected = State(State.entry().gpr,flags)
    eq = f"(= rax {word(0)})"
    exits = {DD_ZERO:(eq,expected),DD_NONZERO:(inv(eq),expected)}
    with Arena() as a:
        a.check("negative",mismatches(walk(a,old,ADJUST,set(exits),State.entry()),exits))
        return a.answers


def check_dd(raw,page,parts):
    machines = [last.guest(raw,cap.page(raw,{}),{}),last.guest(raw,page,parts)]
    def note(vm,pc,size,events):
        events.append(hex(pc-blocks.B))
    for g in machines:
        g.enter = blocks.B+DD_START
        g.exits = [blocks.B+pc for pc in (DD_ZERO,DD_NONZERO)]
        g.uc.ctl_set_exits(g.exits)
        g.negative_trace = []
        for a,b in ((ADJUST,trial.TAIL),(0x14e7b6c,DD_NONZERO)):
            g.uc.hook_add(uc.UC_HOOK_CODE,note,g.negative_trace,begin=blocks.B+a,end=blocks.B+b-1)
    tally = Counter()
    def one(g,n,i,amount,field,enabled,fault):
        g.negative_trace.clear()
        address = blocks.END-4096
        initial = blocks.registers(Random(27144646+n))
        initial.update(rcx=last.OWNER,eflags=0xed7)
        g.uc.mem_write(last.OWNER+0x3630,pack("<QII",address,0,n))
        g.uc.mem_write(last.OWNER+0x2b14,pack("<I",field))
        g.uc.mem_write(last.FLAGS+0x9898,bytes([32 if enabled else 0]))
        data = bytearray(4*n)
        if i>=0:
            data[4*i:4*i+4] = data[-4:] = pack("<I",DD.key)
            g.uc.mem_write(last.RECORDS+16*i,blocks.q(amount&last.MASK))
        if fault:
            # The slot is loaded once for the amount and again on the negative
            # path. Publish an invalid owner at the record read.
            g.publish = (last.RECORDS+16*i,blocks.SP+0xb8,blocks.q(blocks.END-0x2b14))
        else:
            g.publish = None
        g.uc.mem_write(blocks.SP+0xb8,blocks.q(last.OWNER))
        dest,trace,_ = vectors.run(g,initial,address,bytes(data))
        require(all(op in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for op,_,_ in trace),"store")
        return dest,trace,{k:g.uc.reg_read(r) for k,r in blocks.REG.items()}
    for n in (1,4,7,17,65,337):
        for i in sorted({-1,0,n//2,n-1}):
            for amount in ((last.MIN,-1,0,99999,100000,100001,last.MAX) if i>=0 else (0,)):
                for enabled in (False,True):
                    for field in (0,1,1<<31,0xffffffff):
                        fault = enabled and amount<0 and field==0xffffffff
                        x,y = (one(g,n,i,amount,field,enabled,fault) for g in machines)
                        require(x==y,"DD mismatch",n,i,amount,field,enabled)
                        if fault:
                            require(x[0] is None and x[2]["rip"]==blocks.B+0x14e7f4c,"negative fault")
                            tally["published_fault"] += 1
                        else:
                            value = min(100000,max(0,amount)) if enabled else amount&last.MASK
                            require(x[0]==(DD_NONZERO if field else DD_ZERO) and x[2]["r15"]==value,"DD result")
                            tally["negative" if enabled and amount<0 else "other"] += 1
    routes = {}
    for label,g in zip(("O","N16"),machines,strict=True):
        for field in (0,1):
            row = one(g,1,0,-1,field,True,False)
            seen = g.negative_trace
            require(row[0]==(DD_NONZERO if field else DD_ZERO) and seen and seen[0]==hex(ADJUST),
                    "wrong negative branch",field)
            routes[f"{label}/{field}"] = list(seen)
    return tally,routes


def paths(raw,page,parts):
    results = {}
    for source,name,helpers in ((cap.page(raw,{}),"O",{}),(page,"N16",parts)):
        g = last.guest(raw,source,helpers)
        log = []
        def count(vm,pc,n,context):
            log.append((pc-blocks.B,bytes(vm.mem_read(pc,n))))
        g.uc.hook_add(uc.UC_HOOK_CODE,count)
        for n in (0,1,337):
            for amount in ((0,) if not n else (last.MIN,-1,0,100000,100001,last.MAX)):
                log.clear()
                values = pack("<I",trial.SITE.key)+bytes(4*(n-1)) if n else b""
                last.observe(g,n,blocks.HEAP+8192,values,amount,index=0 if n else None)
                label = f"{n}/{amount}"
                require(results.setdefault(label,list(log))==log,"unexpected executed instruction",label,name)
    return {label:len(trace) for label,trace in results.items()}


def audit(raw):
    page = fragment(raw)
    prior = json.loads(last.CERT.read_bytes())
    require(prior["sources"]==last.sources(),"changed P16 input")
    with TemporaryDirectory() as temp:
        root = Path(temp)
        parts = last.pieces(root)
        info = last.prior.identity(page,parts)
        require(info["helpers"]==prior["variants"]["P16"]["pieces"]["helpers"],"helper identity")
        with patch.object(trial,"RELAY",RELAY):
            gate = trial.gate(page,"P16")
        reference = last.prior.native.sample(root/"stock",cap.page(raw,{}),{})
        require(last.prior.native.sample(root/"new",page,parts)==reference and
                cap.build.digest(reference)==prior["native"]["output"],"signal difference")
        dd,routes = check_dd(raw,page,parts)
        return dict(sources=sources(),pieces=info,gate=gate,negative=negative(page),
                    native=prior["native"],cases=last.compare(raw,page,parts),dd=dd,routes=routes,
                    visits=last.visit(raw,page,parts,"P16"),same_paths=paths(raw,page,parts))


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path,nargs="?",default=last.prior.ORIGINAL)
    print(json.dumps(audit(cli.parse_args().original.read_bytes()),indent=1))
