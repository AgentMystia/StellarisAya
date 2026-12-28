"""Bind a counter assignment to its actual receivers and local initializers."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from struct import pack

import unicorn as uc

from patcher import ORIGINAL,angle_product
from . import blocks,opening_seeds as init,opening_stores as stores,publication_orders
from . import counter_assignment as assignment
from .blocks import B,REG,SP,HEAP
from .random_event_fixture import word
from .root_flow import require
from .trade_decision import STREAM


HERE=Path(__file__).resolve().parents[1]/"evidence"
MASK=(1<<32)-1
COUNTRY=HEAP+0x400
CELL=COUNTRY+0x32c


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def archive(name):
    return json.loads((HERE/(name+".json")).read_bytes())


class Draw:
    """Run from the exact CALL, including the optional country-object load."""
    def __init__(self,blob,callers):
        self.targets={int(k,16):int(v,16) for k,v in callers.items()}
        cpu=self.cpu=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        pages={p&-4096 for ret in self.targets for p in (ret-5,ret,stores.CALLER,stores.BEGIN)}
        for low in sorted(pages):
            cpu.mem_map(B+low,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            cpu.mem_write(B+low,blob[low:low+4096])
        cpu.mem_map(HEAP,4096)
        cpu.mem_map(SP&-4096,4096)
        cpu.mem_write(HEAP+8,blocks.q(COUNTRY))
        self.accesses=[]
        def collect(_,event,address,width,value,unused):
            self.accesses.append((event,address,width))
        cpu.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,collect)
        self.clean=cpu.context_save()

    def run(self,ret,previous,stream):
        vm=self.cpu
        vm.context_restore(self.clean)
        vm.mem_write(CELL,pack("<II",previous,stream))
        state=blocks.registers(Random(ret*1000+previous))
        wrapped=self.targets[ret]==stores.CALLER
        state["rdi"]=HEAP if wrapped else CELL
        for name,value in state.items():
            vm.reg_write(REG[name],value)
        self.accesses.clear()
        vm.emu_start(B+ret-5,B+ret,count=128)
        expected=[(uc.UC_MEM_WRITE,SP-8,8)]
        if wrapped:
            expected.append((uc.UC_MEM_READ,HEAP+8,8))
        expected.extend([(uc.UC_MEM_READ,CELL,4),(uc.UC_MEM_READ,CELL+4,4),
                         (uc.UC_MEM_WRITE,CELL,4),(uc.UC_MEM_READ,SP-8,8)])
        require(self.accesses==expected,"different shared accesses",hex(ret),self.accesses)
        out={k:vm.reg_read(r) for k,r in REG.items()}
        require(out["rip"]==B+ret and out["rsp"]==SP and out["rax"]==word(previous,stream)&0x7fffffff
                and vm.mem_read(SP-8,8)==blocks.q(B+ret)
                and vm.mem_read(CELL,8)==pack("<II",(previous+1)&MASK,stream),
                "wrong draw or return",hex(ret))
        return out


def executions(raw,image,previous,*,candidate=angle_product.PRODUCT):
    linked=stores.functions(raw,image,{int(k,16) for k in previous["linked"]["calls"]},
                            candidate=candidate)
    require(linked==previous["linked"],"unverified sites")
    draws=[Draw(x,linked["calls"]) for x in (raw,image)]
    models=[init.Context(x) for x in (raw,image)]
    for a,b in ((0x16c38c0,0x16c39dd),(0x348d110,0x348d166),(0x3497a10,0x3497a50)):
        require(raw[a:b]==image[a:b],"different constructor")
    row=previous["runs"][0]["counter"]
    start,stream,n=row["start"],row["seed"],row["calls"]
    positions=[]
    draws_checked=initialized=0
    registers=[]
    for k in range(n):
        current=start+k
        value=word(current,stream)&0x7fffffff
        local=None
        for ret in sorted(draws[0].targets):
            l,r=(m.run(ret,current,stream) for m in draws)
            require(l==r,"different direct call",hex(ret),k)
            registers.append(l)
            draws_checked+=1
            if ret in init.SITES:
                a,b=(m.run(ret,value) for m in models)
                require(a==b and (local is None or local==a),"different local stream")
                local=a
                initialized+=1
        require(local is not None,"no seed receivers")
        positions.append([k+1,value,*local])
    return dict(original=ORIGINAL,product=candidate,linked=linked,start=start,stream=stream,
                calls=draws_checked,local=initialized,positions=positions,registers=digest(registers),
                distinct=[len({p[i] for p in positions}) for i in (1,2,3)])


def verify_history(record,mapping):
    row=record["counter"]
    start,stream=row["start"],row["seed"]
    require(start==mapping["start"] and stream==mapping["stream"] and start+row["calls"]<=MASK,
            "counter or stream assumptions")
    writes,after,programs={},{},{}
    target=[]
    for tid,site,v,sampled,value in row["rows"]:
        require(site in mapping["linked"]["calls"] and
                1<=v<=len(mapping["positions"]) and mapping["positions"][v-1][1]==value,
                "unbound return")
        writes.setdefault(tid,[]).append(start+v)
        after.setdefault(tid,[]).append(start+sampled)
        programs.setdefault(tid,[]).append(site)
        target.append((v,site))
    require(row["stop"]==start+row["step"] and len(target)==row["calls"] and
            row["sites"]==dict(Counter(s for _,s in target)) and
            row["workload"]=={str(i):len(values) for i,values in writes.items()} and
            row["workers"]==len(set(writes)-{0}),"worker records")
    for label,reads in (("writes",None),("including_shared",after)):
        publication_orders.validate(start,writes,row["stop"],record["schedules"][label],observations=reads)
    return tuple(tuple(programs[t]) for t in sorted(programs)),tuple(sorted(target)),row["step"]


def cross(rows,mapping):
    require(len({r["tag"] for r in rows})==len(rows),"repeated history")
    inputs={r["tag"]:verify_history(r,mapping) for r in rows}
    require(len({tuple(sorted(k["counter"]["sites"].items())) for k in rows})==1,"work shape")
    output=[]
    cache={}
    for x,y in product(inputs,repeat=2):
        p,q=inputs[x],inputs[y]
        args=p[0],q[1],q[2]
        if args not in cache:
            cache[args]=assignment.check(*args)
        result=cache[args]
        if x==y:
            require(result["schedules"]>0,"observed assignment excluded",x)
        output.append(dict(work=x,target=y,**result))
    return output


def analyze(data,previous,mapping):
    require(mapping["original"]==ORIGINAL and mapping["product"]==angle_product.PRODUCT and
            mapping["linked"]==previous["linked"]==data["linked"],"different programs")
    for k in ("country","day","ticks","save","settings","content","display"):
        require(data[k]==previous[k],"changed start",k)
    require(data["roles"]=="AMAMMA" and
            [r["tag"] for r in data["runs"]]==["eq29cA","eq29cM","eq29wA1","eq29wM1","eq29wM2","eq29wA2"],
            "cohort")
    for i,(k,r) in enumerate(zip(data["roles"],data["runs"],strict=True)):
        require(r["image"]==(ORIGINAL if k=="A" else angle_product.PRODUCT) and r["workers"]==(i>=2),
                "wrong launch")
    n=len(mapping["positions"])
    require(n==57 and mapping["calls"]==n*len(mapping["linked"]["calls"]) and
            mapping["local"]==n*len(init.SITES),"call coverage")
    for i,row in enumerate(mapping["positions"],1):
        value=word(mapping["start"]+i-1,mapping["stream"])&0x7fffffff
        local=word(value,STREAM)
        require(row==[i,value,local,word(local,0)&0x7fffffff],"incorrect response table",i)
    require(mapping["distinct"]==[len({p[j] for p in mapping["positions"]}) for j in (1,2,3)],
            "distinct projections")
    return dict(measured=digest(data),earlier=digest(previous),table=digest(mapping),
                current=cross(data["runs"],mapping),regression=cross(previous["runs"],mapping))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("--programs",type=Path,nargs=2)
    cli.add_argument("--previous",action="store_true")
    args=cli.parse_args()
    before=archive("opening-stores")
    if args.programs:
        result=executions(*(p.read_bytes() for p in args.programs),before)
    else:
        table=archive("v28m-opening-calls")
        if args.previous:
            result=cross(before["runs"],table)
        else:
            result=analyze(archive("v28m-opening"),before,table)
    print(json.dumps(result,indent=1,sort_keys=True))
