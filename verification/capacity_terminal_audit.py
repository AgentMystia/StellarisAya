"""Actual immediate exits, both DE continuations and counterexamples to short gates."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory

import unicorn as uc

from . import capacity_order_audit as prior, capacity_terminal as variant, capacity_terminal_paths as proof
from . import blocks, serial_vectors as vectors
from .root_flow import require


cap, base = prior.cap, prior.cases
CERT = prior.CERT.with_name("capacity-terminal.json")
EXITS = dict(dd=(variant.DD_EMPTY,cap.SITES["dd"].miss),de=(variant.DE_SKIP,variant.DE_CALL),
             last=(cap.SITES["last"].miss,))


def sources():
    return {str(p.relative_to(prior.ROOT)):cap.build.digest(p.read_bytes()) for p in
            (prior.CERT,Path(__file__),Path(variant.__file__),Path(proof.__file__))}


def observe(g,name,n,address,data,*,published=None,amount=0,aux=False):
    spec = cap.SITES[name]
    start,owner = base.START[name]
    g.enter = blocks.B+start
    g.exits = [blocks.B+pc for pc in (*EXITS[name],spec.hit)]
    g.uc.ctl_set_exits(g.exits)
    state = blocks.registers(Random(27144646+n))
    state.update({owner:base.OWNER,"r15":amount&((1<<64)-1),"eflags":0xed7})
    g.uc.mem_write(base.OWNER+0x3630,pack("<QII",address,0,n&0xffffffff))
    g.publish = ((address+4*published[0],address+4*published[1],pack("<I",spec.key))
                 if published is not None else None)
    calls = []
    if aux:
        def count(vm,pc,size,context):
            calls.append(pc)
        hook = g.uc.hook_add(uc.UC_HOOK_CODE,count,begin=blocks.B+spec.dest,end=blocks.B+spec.dest)
    stop,trace,_ = vectors.run(g,state,address,data)
    if aux:
        g.uc.hook_del(hook)
    require(all(op in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for op,_,_ in trace),"unexpected store")
    return stop,trace,{k:g.uc.reg_read(reg) for k,reg in blocks.REG.items()},len(calls)


def compare(raw,page,parts):
    machines = [base.guest(raw,cap.page(raw,{}),{}),base.guest(raw,page,parts)]
    stats = {}
    for name,s in cap.SITES.items():
        tally = Counter()
        def check(kind,n,address,data,*,hit=False,amount=0,published=None):
            x,y = [observe(g,name,n,address,data,amount=amount,published=published) for g in machines]
            require(x==y,"different result",name,n,kind,x[0],y[0],[k for k in x[2] if x[2][k]!=y[2][k]])
            if kind=="fault":
                require(x[0] is None and x[2]["rip"]==blocks.B+s.head,"wrong first touch")
            else:
                expected = s.hit if hit else (variant.DD_EMPTY if name=="dd" and n<=0 else
                           (variant.DE_CALL if amount else variant.DE_SKIP) if name=="de" else s.miss)
                require(x[0]==expected,"wrong continuation",name,n,x[0],expected)
            tally[kind] += 1
            return x
        key = pack("<I",s.key)
        for n in (0,-1,-2147483648):
            for amount in (0,1,-1):
                check("nonpositive",n,blocks.END,b"",amount=amount)
        for n in (*range(1,35),63,64,65,108,210,238,240,256,266,270,277,283,288,336,337,1025,16384):
            for i in range(-1,n) if n<=34 else (-1,0,1,15,16,17,n//2,n-2,n-1):
                data = bytearray(n*4)
                if i>=0:
                    data[4*i:4*i+4] = data[-4:] = key
                address = blocks.END-4096-4*n+(n&3)
                for amount in ((0,1) if name=="de" and i<0 else (0,)):
                    x = check("valid",n,address,bytes(data),hit=i>=0,amount=amount)
                    logical = [a for _,a,_ in x[1][2:] if (a-address)%4==0]
                    require(logical==[address+4*j for j in range(n if i<0 else i+1)],"wrong read prefix")
        for i in (*range(66),127,128,210,337,1025):
            for extra in range(4):
                addr = blocks.END-4*i-extra
                n = 2147483647 if i&1 else i+17
                check("fault",n,addr,bytes(4*i+extra))
                if i:
                    check("last_read",n,addr,bytes(4*i-4)+key+bytes(extra),hit=True)
        for i in (0,1,7,8,15,16,17,31,32,63,64,127,128,210,335):
            for dst in (i+1,336):
                x = check("publish",337,blocks.END-4096-1,bytes(4*337),hit=True,published=(i,dst))
                require(x[2][s.cur]==4*dst,"future read")
        stats[name] = tally
    return stats


def differences(raw,page,parts):
    ref = base.guest(raw,cap.page(raw,{}),{})
    out = {}
    for trial,name,addr,new,n,amount in (
        ("length","dd",0x14e7ad3,0x7f,1,0),
        ("sum","de",0x14e7c7b,0x75,1,0),
        ("flags","last",0x14e7f02,0x85,7,0)):
        # TEST and CMP both continue for 28 and 4, with different parity.
        changed = bytearray(page)
        offset = addr-cap.ORIGIN
        require(changed[offset]=={"dd":0x7e,"de":0x74,"last":0x39}[name],"control encoding")
        changed[offset] = new
        mutant = base.guest(raw,bytes(changed),parts)
        x,y = [observe(g,name,n,blocks.END-4,bytes(4),amount=amount) for g in (ref,mutant)]
        require(x!=y,"undetected change",trial)
        if name=="last":
            require(x[0] is y[0] is None and x[1]==y[1] and x[2]["rip"]==y[2]["rip"]
                    and x[2]["eflags"]!=y[2]["eflags"],"fault status not distinguished")
        else:
            require(x[0]!=y[0],"control flow unchanged")
        out[trial] = dict(pc=hex(addr),stops=[hex(r[2]["rip"]-blocks.B) for r in (x,y)],
                          regs=[k for k in x[2] if x[2][k]!=y[2][k]])
    return out


def audit(raw):
    cert = json.loads(prior.CERT.read_bytes())
    require(cert["sources"]==prior.sources() and cert["original"]==cap.ORIGINAL,"unknown C16 evidence")
    page,branches = variant.fragment(raw)
    result = dict(sources=sources(),branches=branches,surroundings=proof.surroundings(raw,page))
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        reference = prior.native.sample(work/"reference",cap.page(raw,{}),{})
        require(cap.build.digest(reference)==cert["native"]["output"],"wrong stock signal")
        for i in (1,2):
            dest = work/str(i)
            dest.mkdir()
            parts = cap.assemble(dest,16)
            pieces = prior.identity(page,parts)
            require(pieces["helpers"]==cert["variants"]["C16"]["pieces"]["helpers"],"helper changed")
            require(prior.native.sample(dest/"signal",page,parts)==reference,"signal mismatch")
        result.update(pieces=pieces,native=cert["native"],
                      gates={k:proof.gate(page,parts[k],k) for k in cap.SITES},
                      checks=compare(raw,page,parts),wrong=differences(raw,page,parts))
        visits = result["entries"] = {}
        previous = cap.page(raw,cap.changes(raw))
        for name in cap.SITES:
            visits[name] = {}
            for n in (1,4,31,32,63,64,65,337):
                control = base.guest(raw,previous,parts)
                require(observe(control,name,n,blocks.HEAP+8192,bytes(n*4),aux=True)[3]==1,
                        "unexpected C16 route")
                g = base.guest(raw,page,parts)
                entry = observe(g,name,n,blocks.HEAP+8192,bytes(n*4),aux=True)[3]
                require(entry==int((name=="last" and n>=64) or (name!="last" and n>=32)),
                        "unexpected helper route",name,n,entry)
                visits[name][str(n)] = entry
    return result


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path,nargs="?",default=prior.ORIGINAL)
    print(json.dumps(audit(cli.parse_args().original.read_bytes()),indent=1))
