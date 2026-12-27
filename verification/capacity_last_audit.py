"""Compare the whole 0x179 lookup, amount read, saturation and zero paths."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory
import unicorn as uc

from . import blocks, serial_vectors as vectors
from . import capacity_last as trial, capacity_terminal_audit as parent
from .root_flow import require


prior,cap = parent.prior,trial.cap
CERT = prior.CERT.with_name("capacity-last.json")
DEFS = 0x47c7538
OWNER = prior.cases.OWNER
FLAGS,RECORDS = blocks.HEAP+0x10000,blocks.HEAP+0x40000
MASK = 2**64-1
MIN,MAX = -(1<<63),(1<<63)-1


def sources():
    files = (Path(__file__),Path(trial.__file__),prior.CERT,parent.CERT)
    return {str(p.relative_to(prior.ROOT)):cap.build.digest(p.read_bytes()) for p in files}


def pieces(dest):
    blob = cap.assemble(dest,16)["last"]
    return {"dd":b"\xcc","de":b"\xcc","last":blob}


def guest(raw,page,parts):
    g = prior.cases.guest(raw,page,parts)
    g.uc.mem_map(blocks.B+(DEFS&-4096),4096,uc.UC_PROT_READ)
    g.enter = blocks.B+trial.START
    g.exits = [blocks.B+trial.STOP]
    g.uc.ctl_set_exits(g.exits)
    g.uc.mem_write(blocks.SP+0xb8,blocks.q(OWNER))
    g.uc.mem_write(blocks.B+DEFS,blocks.q(FLAGS))
    g.uc.mem_write(OWNER+0x3658,blocks.q(RECORDS))
    return g


def observe(g,n,address,data,value,*,enabled=True,index=None,publish=None):
    regs = blocks.registers(Random(27144646+n))
    regs.update(rbx=OWNER,eflags=0xed7)
    g.uc.mem_write(OWNER+0x3630,pack("<QII",address,0,n&0xffffffff))
    g.uc.mem_write(FLAGS+0x103d8,bytes([32 if enabled else 0]))
    if index is not None:
        g.uc.mem_write(RECORDS+16*index,blocks.q(value&MASK))
    g.publish = ((address+4*publish,address+4*index,pack("<I",trial.SITE.key))
                 if publish is not None else None)
    stop,trace,_ = vectors.run(g,regs,address,data)
    require(all(op in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for op,_,_ in trace),"store")
    return stop,trace,{name:g.uc.reg_read(reg) for name,reg in blocks.REG.items()}


def compare(raw,page,parts):
    machines = [guest(raw,cap.page(raw,{}),{}),guest(raw,page,parts)]
    key = pack("<I",trial.SITE.key)
    stats = Counter()
    def check(kind,n,addr,data,value=0,**kw):
        x,y = [observe(g,n,addr,data,value,**kw) for g in machines]
        require(x==y,"different result",kind,n,value,kw,[r for r in x[2] if x[2][r]!=y[2][r]])
        if kind=="fault":
            require(x[0] is None and x[2]["rip"]==blocks.B+trial.SITE.head,"fault PC")
        else:
            index = kw.get("index")
            amount = min(100000,max(value,0)) if kw.get("enabled",True) else value&MASK
            require(x[0]==trial.STOP and x[2]["rax"]==(amount if index is not None else 0)
                    and x[2]["rdx"]==0,"returned amount")
            if index is not None:
                require(x[2]["rdi"]==index*4 and x[1][-1][1:]==(RECORDS+16*index,8),"wrong record")
        stats[kind] += 1
    for n in (0,-1,-2147483648):
        check("nonpositive",n,blocks.END,b"")
    for n in (*range(1,35),63,64,65,108,210,238,240,256,266,270,277,283,288,336,337,1025):
        addr = blocks.END-8192-(n//2)*4+(n&3)
        check("miss",n,addr,bytes(4*n))
        for i in range(n) if n<=34 else (0,1,15,16,17,n//2,n-2,n-1):
            data = bytearray(4*n)
            data[4*i:4*i+4] = data[-4:] = key
            check("hit",n,addr,bytes(data),4*(i+1),index=i)
    for i in (*range(66),127,128,210,337,1025):
        for extra in range(4):
            addr = blocks.END-4*i-extra
            n = 2147483647 if i&1 else i+17
            check("fault",n,addr,bytes(4*i+extra))
            if i:
                check("last_read",n,addr,bytes(4*i-4)+key+bytes(extra),-1,index=i-1)
    for n in (1,4,7,31,64,337):
        for value in (MIN,MIN+1,MIN+99999,MIN+100000,-1,0,1,99999,100000,100001,MAX):
            for enabled in (True,False):
                check("amount",n,blocks.HEAP+128,bytes(4*n-4)+key,value,index=n-1,enabled=enabled)
    for i in (0,1,7,8,15,16,17,31,32,63,64,127,128,210,335):
        for dst in (i+1,336):
            check("publish",337,blocks.END-4097,bytes(4*337),123456,index=dst,publish=i)
    # A successful key read does not guarantee that the definition, owner
    # or amount record is accessible. Check faults after restoring the cursor.
    for i in (0,1,16,31,64,336):
        for slot,value,restore,pc in (
                (blocks.B+DEFS,blocks.END-0x103d8,FLAGS,0x14e7f0f),
                (blocks.SP+0xb8,blocks.END-0x3658,OWNER,0x14e7f1e),
                *((OWNER+0x3658,blocks.END-16*i-tail,RECORDS,0x14e7f25) for tail in range(8))):
            for g in machines:
                g.uc.mem_write(slot,blocks.q(value))
            x,y = [observe(g,337,blocks.HEAP+8192,bytes(4*i)+key+bytes(4*(336-i)),0,index=i)
                   for g in machines]
            require(x==y and x[0] is None and x[2]["rip"]==blocks.B+pc,"amount fault",i,hex(pc))
            for g in machines:
                g.uc.mem_write(slot,blocks.q(restore))
            stats["amount_fault"] += 1
    return stats


def control(raw,page,parts):
    offset = trial.AMOUNT+10-cap.ORIGIN
    require(page[offset]==0x7c,"JL")
    wrong = page[:offset]+b"\x78"+page[offset+1:]
    programs = [guest(raw,cap.page(raw,{}),{}),guest(raw,wrong,parts)]
    rows = [observe(g,1,blocks.HEAP+128,pack("<I",trial.SITE.key),MIN,index=0) for g in programs]
    answers = [x[2]["rax"] for x in rows]
    require(answers==[0,100000] and rows[0][1]==rows[1][1],"undetected overflow")
    return dict(answers=answers,query=trial.clamp(wrong,wrong=True))


def visit(raw,page,parts,key):
    g = guest(raw,page,parts)
    events = []
    def count(vm,pc,size,context):
        events.append(pc-blocks.B)
    for addr in (trial.SITE.head,trial.SITE.dest):
        g.uc.hook_add(uc.UC_HOOK_CODE,count,begin=blocks.B+addr,end=blocks.B+addr)
    out = {}
    for n in (0,1,2,3,4,7,8,15,31,32,63,64,65,337):
        events.clear()
        observe(g,n,blocks.HEAP+128,bytes(n*4),0)
        heads,entries = (events.count(addr) for addr in (trial.SITE.head,trial.SITE.dest))
        require(entries<=1 and (n>(31 if key=="L16" else 3) or (heads,entries)==(n,0)),"short route")
        out[str(n)] = [heads,entries]
    return out


def audit(raw):
    require(cap.build.digest(raw)==cap.ORIGINAL,"wrong stock")
    older = json.loads(prior.CERT.read_bytes())
    last = json.loads(parent.CERT.read_bytes())
    require(older["sources"]==prior.sources() and last["sources"]==parent.sources(),"changed proofs")
    result = dict(sources=sources(),variants={})
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        stock = prior.native.sample(root/"stock",cap.page(raw,{}),{})
        require(cap.build.digest(stock)==older["native"]["output"],"stock fault record")
        result["native"] = older["native"]
        parts = pieces(root)
        require(cap.build.digest(parts["last"])==last["pieces"]["helpers"]["last"]==
                older["variants"]["C16"]["pieces"]["helpers"]["last"],"changed helper")
        for key in trial.KEYS:
            page = trial.fragment(raw,key)
            require(prior.native.sample(root/key,page,parts)==stock,"changed signals")
            result["variants"][key] = dict(pieces=prior.identity(page,parts),gate=trial.gate(page,key),
                clamp=trial.clamp(page),controls=control(raw,page,parts),cases=compare(raw,page,parts),
                visits=visit(raw,page,parts,key))
    return result


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path,nargs="?",default=prior.ORIGINAL)
    print(json.dumps(audit(cli.parse_args().original.read_bytes()),indent=1))
