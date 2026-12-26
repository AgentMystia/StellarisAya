"""Check the first native callback with and without a mapped future slot.

The declared array contains 17 rows, of which only the current prefix
is readable. This is a counterexample to using the length alone to prove
immediate readability. It does not establish that such storage occurs in
a game. Positive controls use 16 and 17 fully readable rows. No callback
is substituted or run in the prefix test. Whole-loop tests use year.py.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import random
import struct
import sys

import unicorn as uc


# Site, byte stride, address just before the first indirect CALL, live inputs.
CASES = (
    ("release_hint",32,0xE9D77A,"rdi rsi rax rbx rbp rsp r12 r13 r14 r15"),
    ("retain",32,0xA2B0EB,"rbx r12 rbp rdi rax rsp r13 r14 r15"),
    ("update_hint",8,0x360DA54,"rdi rsi rax rbx rbp rsp r12 r13 r14 r15"),
)
SEED = 27144646


def run_site(blocks,images,site,stride,stop,live):
    B,END,SP = blocks.B,blocks.END,blocks.SP
    obj,vt,header = blocks.HEAP+0x500,blocks.HEAP+0x900,END+0x1000
    rng = random.Random(SEED)
    guests = {tag:blocks.Guest(data) for tag,data in images.items()}
    events = {tag:[] for tag in guests}
    def observe(vm,access,address,width,value,trace):
        trace.append((access,address,width,vm.reg_read(blocks.REG["rip"])-B))
    for tag,g in guests.items():
        g.configure(site)
        g.exits = [B+stop]
        g.uc.ctl_set_exits(g.exits)
        g.uc.hook_add(uc.UC_HOOK_MEM_READ,observe,events[tag],END-1024,END-1)
        g.uc.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,observe,events[tag])
        g.uc.hook_add(uc.UC_HOOK_MEM_WRITE,observe,events[tag])
        g.uc.mem_write(obj,blocks.q(vt)+bytes((0,1)))
        # Known non-identity name, real counted release, ordinary UI receiver.
        for offset,target in ((8,0xA2B1C0),(96,0xA2B1D0),(64,0xA28530)):
            g.uc.mem_write(vt+offset,blocks.q(B+target))
        g.uc.mem_write(SP+8,blocks.q(obj))
        g.uc.mem_write(header+8,struct.pack("<QII",header+256,17,0))
    report = {tag:dict(callbacks=0,early_reads=0,faults=[]) for tag in guests}
    for count,readable in [(16,16),(17,17)]+[(17,n) for n in range(1,17)]:
        base = END-stride*readable
        state = blocks.registers(rng)
        if site=="release_hint":
            state.update(r12=base,rbx=0,r13=count*stride)
        elif site=="retain":
            state.update(r13=header,r14=base+count*stride,r15=base)
        else:
            state.update(r15=base,r13=0,rbp=count*stride)
        row = (blocks.q(obj)+rng.randbytes(8)+blocks.q(obj)+rng.randbytes(8))[:stride]
        future = base+16*stride
        reference = None
        for tag,g in guests.items():
            trace = events[tag]
            trace.clear()
            g.uc.mem_write(base,row*readable)
            ahead = count==17 and tag=="v11s"
            try:
                ip = g.run(state)
            except RuntimeError as exc:
                assert isinstance(exc.__cause__,uc.UcError) and exc.__cause__.errno==uc.UC_ERR_READ_UNMAPPED
                assert ahead and readable<count and len(trace)==1,(site,tag,trace)
                typ,addr,width,pc = trace[0]
                assert (typ,addr,width)==(uc.UC_MEM_READ_UNMAPPED,future,8)
                report[tag]["faults"].append([readable,hex(pc),hex(addr),width])
                continue
            assert ip==stop and not (ahead and readable<count)
            if ahead:
                assert trace.pop(0)[:3]==(uc.UC_MEM_READ,future,8)
                report[tag]["early_reads"] += 1
            assert trace and all(a==uc.UC_MEM_READ and base<=p<p+w<=base+stride for a,p,w,_ in trace)
            values = [g.uc.reg_read(blocks.REG[k]) for k in live.split()]
            result = (values,[(p,w) for _,p,w,_ in trace])
            if tag=="original":
                reference = result
            assert result==reference,(site,tag,count,readable,result,reference)
            report[tag]["callbacks"] += 1
    return dict(site=site,stride=stride,call=hex(stop),images=report)


def verify(stock,stack,candidate):
    if not __debug__:
        raise RuntimeError("Use a Python interpreter with assertions enabled")
    from patcher import ORIGINAL, V11S, RESEARCH, CURRENT_BUILDS
    from verification import blocks,year
    images = dict(original=stock,v11s=stack,candidate=candidate)
    digests = {tag:sha256(data).hexdigest() for tag,data in images.items()}
    assert digests["original"] == ORIGINAL and digests["v11s"] == V11S
    assert digests["candidate"] in {RESEARCH[v] for v in CURRENT_BUILDS}
    sites = [run_site(blocks,images,*case) for case in CASES]
    loops = {}
    for fn in (year.hint_vectors,year.retain_vectors,year.retain_chain,year.update_vectors):
        guests = [blocks.Guest(images[t]) for t in ("original","candidate")]
        loops[fn.__name__] = fn(guests,256,SEED)
    return dict(sha256=digests,sites=sites,loops=loops,scope=__doc__.strip())


if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path)
    p.add_argument("v11s",type=Path)
    p.add_argument("candidate",type=Path)
    args = p.parse_args()
    report = verify(args.original.read_bytes(), args.v11s.read_bytes(), args.candidate.read_bytes())
    print(json.dumps(report,indent=2))
