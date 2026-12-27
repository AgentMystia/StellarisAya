"""Straight-line hot insertion. Original allocating, interior, and exceptional suffixes stay put."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack_from

from capstone import CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_REG_RIP,X86_OP_MEM

from benchmarks import copy_parent as parent
from patcher import ORIGINAL,angle_product,build
from . import blocks,copy_parent as copies,insert_events as events,paired_stack as prior
from .root_flow import require,take
from .register_machine import DIS


@dataclass(frozen=True)
class Pathway:
    flag:str
    start:int
    room:int
    store:int
    tail:int
    restore:int
    end:int
    target:int
    callers:tuple

    @property
    def pieces(self):
        return ((self.start,self.room),(self.store,self.tail),(self.restore,self.end))

    @property
    def exits(self):
        return (self.room+6,self.tail+6)


KEY=Pathway("K",0xa2b210,0xa2b22b,0xa2b2c4,0xa2b2e5,0xa2b39a,0xa2b3a9,
            0x3829dc0,tuple(prior.CALLERS.values()))
ROW=Pathway("T",0xa2b3b0,0xa2b3cd,0xa2b46e,0xa2b4af,0xa2b53b,parent.END,
            0x3829e40,tuple(prior.CALLERS))
PATHS={"K":(KEY,),"T":(ROW,),"B":(KEY,ROW)}
AUX=KEY.target
LIMIT=0x3829f00


def rel(at,code,target):
    return code+pack("<i",target-at-len(code)-4)


def emit(m,route):
    buf=bytearray()
    for j,(lo,hi) in enumerate(route.pieces):
        buf.extend(m[lo:hi])
        if j<2:
            buf.extend(rel(route.target+len(buf),bytes((15,0x84+j)),hi+6))
    return buf


def local(m,name):
    require(name in PATHS and build.digest(m)==angle_product.PRODUCT and not any(m[AUX:LIMIT]),"inputs")
    image=bytearray(m)
    for route in PATHS[name]:
        for site in route.callers:
            image[site:site+5]=rel(site,b"\xe8",route.target)
        part=emit(m,route)
        require(route.target+len(part)<= (ROW.target if route==KEY else LIMIT),"hot range")
        image[route.target:route.target+len(part)]=part
    return bytes(image)


def mapping(m,trial,name):
    """Induction on three original basic blocks. No hidden control or RIP-relative data."""
    links={}
    areas=[]
    for route in PATHS[name]:
        pc=route.target
        for site in route.callers:
            require(take(DIS,m,site,f"call {route.start:#x}")==site+5 and
                    take(DIS,trial,site,f"call {route.target:#x}")==site+5,"caller return")
            areas.append((site,site+5))
        for j,(lo,hi) in enumerate(route.pieces):
            origin=lo
            for ins in DIS.disasm(m[lo:hi],lo):
                require(ins.address==origin and not ins.group(CS_GRP_JUMP) and not ins.group(CS_GRP_CALL)
                        and not any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in ins.operands)
                        and ins.group(CS_GRP_RET)==(origin+1==route.end)
                        and trial[pc:pc+ins.size]==ins.bytes,"different basic block",hex(origin))
                links[pc]=origin
                origin+=ins.size
                pc+=ins.size
            require(origin==hi,"incomplete block")
            if j==2:
                break
            cond,inv=("jne","je") if not j else ("je","jne")
            following=route.pieces[j+1][0]
            require(take(DIS,m,hi,f"{cond} {following:#x}")==hi+6 and
                    take(DIS,trial,pc,f"{inv} {hi+6:#x}")==pc+6,"wrong complementary edge")
            links[pc]=hi
            pc+=6
        areas.append((route.target,pc))
    edge=0
    for start,end in sorted(areas):
        require(edge<=start<end and m[edge:start]==trial[edge:start],"external modification")
        edge=end
    require(trial[edge:]==m[edge:],"modified suffix")
    return links


class Machine(events.Machine):
    def __init__(self,raw,links,allocate):
        self.links=links
        super().__init__(raw,allocate=allocate)

    def snapshot(self):
        d=super().snapshot()
        pc=d["rip"]-blocks.B
        d["rip"]=blocks.B+self.links.get(pc,pc)
        return d

    def step(self,vm,addr,size,data):
        pc=addr-blocks.B
        super().step(vm,blocks.B+self.links.get(pc,pc),size,data)


class Full(copies.Replay):
    def __init__(self,raw,links):
        self.links=links
        super().__init__(raw,[(AUX&-4096,4096)])

    def step(self,vm,addr,size,data):
        pc=addr-blocks.B
        super().step(vm,blocks.B+self.links.get(pc,pc),size,data)


def inserted(stock,trial,links):
    totals=Counter()
    h=sha256()
    for allocate in (False,True):
        a=Machine(stock,{},allocate)
        b=Machine(trial,links,allocate)
        for mode in ("copy","scaled"):
            for case in (["full","full_key","full_both"] if allocate else events.cases(mode)):
                for n in (*range(16),24,31,63):
                    before=a.run(mode,case,n)
                    after=b.run(mode,case,n)
                    require(before==after and events.expected_pcs(a.pcs)==b.pcs,"changed pair",mode,case,n,
                            [k for k in before if before[k]!=after[k]])
                    h.update(repr((mode,case,n,after["state"],after["events"])).encode())
                    h.update(after["memory"]+after["stack"]+after["new"])
                    totals[case]+=1
                    totals.update(callbacks=len(after["callbacks"]),faults=len(after["faults"]),
                                  all_events=len(after["events"]),writes=len(after["pushes"]))
    return dict(counts=totals,trace=h.hexdigest())


def parents(stock,trial,links):
    ref=copies.Replay(stock)
    test=Full(trial,links)
    totals=Counter()
    h=sha256()
    for i,(n,k,scale) in enumerate(parent.JOBS):
        for kind in sorted(copies.MIXES) if n==7 and not k else ("stable",):
            a=ref.run(i,kind)
            b=test.run(i,kind)
            require(a==b and events.expected_pcs(ref.pcs)==test.pcs,"changed parent",i,kind,
                    [k for k in a if a[k]!=b[k]])
            h.update(repr((i,kind,a["events"],a["state"])).encode())
            h.update(a["stack"])
            h.update(a["heap"])
            totals[kind]+=1
            totals.update(instructions_O=len(ref.pcs),instructions_M=len(test.pcs),memory=len(a["events"]),
                          public=len(a["public"]),insertions=len(a["calls"]))
    earlier=json.loads((Path(__file__).parents[1]/"evidence/copy-parent.json").read_bytes())
    require(totals==earlier["totals"] and h.hexdigest()==earlier["trace"],"old controls")
    return dict(totals=totals,trace=h.hexdigest())


def reject(m,trial,name,links):
    counts=Counter()
    for route in PATHS[name]:
        targets={b:a for a,b in links.items()}
        for src in (*route.callers,route.room,route.tail,route.start,route.end-1,route.store,route.restore):
            pc=targets.get(src,src)
            for at in (pc,pc+(2 if src in (route.room,route.tail) else 1) if src!=route.end-1 else pc-1):
                broken=bytearray(trial)
                broken[at]^=1
                try:
                    mapping(m,broken,name)
                except ValueError:
                    counts[route.flag]+=1
                else:
                    raise ValueError("accepted mutation",name,hex(at))
    return counts


def measure(stock,m,tags):
    require(__debug__ and build.digest(stock)==ORIGINAL and build.digest(m)==angle_product.PRODUCT,"images")
    out={}
    for k in tags:
        trial=local(m,k)
        links=mapping(m,trial,k)
        out[k]=dict(image=build.digest(trial),helper=build.digest(trial[AUX:LIMIT]),instructions=len(links),
                    mapping=build.digest(repr(sorted(links.items())).encode()),negatives=reject(m,trial,k,links),
                    paired=inserted(stock,trial,links),parent=parents(stock,trial,links))
    return dict(stock=ORIGINAL,motion=angle_product.PRODUCT,variants=out)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("motion",type=Path)
    p.add_argument("--tags",default="KTB")
    args=p.parse_args()
    print(json.dumps(measure(args.stock.read_bytes(),args.motion.read_bytes(),args.tags),sort_keys=True,indent=1))
