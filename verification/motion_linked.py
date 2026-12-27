"""Check executed encodings and attainable cost corners on the actual stock and M code."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

import unicorn as uc

from benchmarks import (trig_oracle as oracle,trig_wave as wave,trig_proof as proof,band_trig as angle,
                        band_trig_check as inputs,trig_fourth2_trace as complete,trig_routes_check as routes)
from patcher import ORIGINAL,angle_product,build
from . import (blocks,motion_parent as actor,mutation_refinement_roots as root,fourth_cases as fourth,
               motion_total as theory,motion_cost as prior,motion_exact as precise)
from .root_flow import LOOPS,require
from .register_machine import DIS,GPRS,SHORT


def vector(op,arg,n):
    mul=op in ("mul","imul")
    divide=op in ("div","idiv")
    if divide:
        require(arg in GPRS or arg in SHORT,"unrecognized divisor",arg)
    return (1,n,int(op.startswith("j")),int(divide),int(mul),
            int(mul and "," not in arg),int(op=="xchg"),
            int(op=="idiv" and arg in GPRS),int(op=="div" and arg in GPRS))


class Recorder:
    def __init__(self,image):
        self.image=image
        self.ops={}
        self.visits=[]

    def append(self,vm,pc,length,_):
        pc-=blocks.B
        self.visits.append(pc)
        if pc not in self.ops:
            raw=bytes(vm.mem_read(blocks.B+pc,length))
            op,=DIS.disasm_lite(raw,pc)
            require(op[1]==length,"decoded length",hex(pc))
            self.ops[pc]=vector(op[2],op[3],length)
        require(self.ops[pc][1]==length,"instruction boundary changed")

    def counts(self,visits=None):
        result=[0]*9
        for pc,n in Counter(self.visits if visits is None else visits).items():
            if pc not in self.ops:
                addr,length,op,arg=next(DIS.disasm_lite(self.image[pc:pc+15],pc,count=1))
                require(addr==pc,"no operation")
                self.ops[pc]=vector(op,arg,length)
            for i,t in enumerate(self.ops[pc]):
                result[i]+=n*t
        return tuple(result)

    def bind(self,vm):
        vm.hook_add(uc.UC_HOOK_CODE,self.append)


def branches(pc_list,target,record):
    result=[]
    for pc,next_pc in zip(pc_list,pc_list[1:]+[target],strict=True):
        _,width,jump=record.ops[pc][:3]
        require(jump or next_pc==pc+width,"unexpected step",hex(pc))
        if jump:
            result.append([hex(pc),hex(next_pc),int(pc+width!=next_pc)])
    return result


def components(stock,image):
    require(stock[wave.ENTRY:wave.START]==image[wave.ENTRY:wave.START] and
            stock[wave.STOP:wave.END]==image[wave.STOP:wave.END],"Wave exterior")
    inputs.wave(stock)
    replacement=image[wave.START:wave.STOP]
    require(build.digest(replacement)==proof.BLOCK,"Wave bytes")
    arithmetic=proof.arithmetic()
    proof.shape(replacement)
    saved=json.loads((inputs.HERE/"trig_wave_proof.json").read_bytes())
    require(arithmetic["paths"]==saved["arithmetic"]["paths"],"component paths")
    targets=dict(large_square=wave.SECOND,general=wave.FOURTH,direct=wave.EXIT)
    pair=[(oracle.Helper(raw),Recorder(raw)) for raw in (stock,image)]
    options={}
    amounts=Counter()
    for x in oracle.cases():
        kind=("unchanged" if abs(x)>proof.LIMIT else "large_square" if abs(x)>proof.INNER else
              "direct" if 0<=x<=angle.QUARTER else "general")
        a,b=[r.run(x) for r,_ in pair]
        require(a==b,"helper join, operand sequence, stack or return",x)
        amounts[kind]+=1
        if kind=="unchanged":
            require(pair[0][0].trace==pair[1][0].trace,"unrelated instructions")
            continue
        target=targets[kind]
        suffix=None
        result=dict(join=hex(target))
        for name,(r,c) in zip(("stock","candidate"),pair,strict=True):
            index=r.trace.index(target)
            if suffix is None:
                suffix=r.trace[index:]
            require(r.trace[index:]==suffix,"different continuation")
            pcs=r.trace[:index]
            result[name]=c.counts(pcs)[:5]
            result[name+"_extra"]=c.counts(pcs)[5:]
            result[name+"_branches"]=branches(pcs,target,c)
            result[name+"_sequence"]=sha256(b"".join(pack("<IB",p,c.ops[p][1]) for p in pcs)).hexdigest()
            require(index==saved["costs"]["costs"][kind]["stock" if name=="stock" else "wave"],
                    "instruction count")
        require(options.setdefault(kind,result)==result,"path-dependent cost",kind,x)
    options["unchanged"]=dict(stock=theory.ZERO,candidate=theory.ZERO,stock_extra=[0]*4,candidate_extra=[0]*4)
    require(set(options)==set(arithmetic["paths"])==amounts.keys(),"unobserved class")
    for k,v in options.items():
        v.update(samples=amounts[k],words=arithmetic["paths"][k])
        old=tuple(json.loads(prior.FILE.read_bytes())["deltas"]["Wave/"+k])
        change=theory.diff(v["stock"]+tuple(v["stock_extra"]),v["candidate"]+tuple(v["candidate_extra"]))
        require(change[:1]+change[2:]==old[:1]+old[2:],"different extended cost",k)
    return options


def root_inputs():
    selected=set(range(0,42))
    for n in [1<<k for k in range(6,64)]+[3<<32,prior.LO,prior.HI,theory.SWITCH,angle.SIGN-1]:
        selected.update(x for x in range(n-2,n+3) if 0<=x<angle.SIGN)
    selected.update(row["n"] for row in json.loads(prior.FILE.read_bytes())["motion_inputs"].values())
    selected.update([10088997850,10064904970,10090805209,10259461469,10181617202,10174555145])
    selected.update(angle.pair(u,u) for u in (0,1,angle.FIRST_WRAP,angle.SIGN-1,449,7375))
    selected.update((angle.SIGN,angle.SIGN+1,angle.SIGN+7,angle.MOD-2,angle.MOD-1))
    return sorted(selected)


def roots(stock,image):
    models=json.loads((precise.HERE/"proof-v27dc.json").read_bytes())["costs"]["models"]
    answer={}
    for site in "ABCD":
        d=site=="D"
        key="root_"+site.lower()
        reg="rdi" if d else LOOPS[key][0]
        runs=[]
        for raw in (stock,image):
            vm=fourth.machine(raw) if d else root.Run(raw,key)
            recorder=Recorder(raw)
            recorder.bind(vm.vm)
            runs.append((vm,recorder))
        costs=Counter()
        examples={}
        checks=sha256()
        for n in root_inputs():
            registers=blocks.registers(Random(27144646+n))|{reg:n}
            values=[]
            outputs=[]
            for machine,r in runs:
                r.visits.clear()
                outputs.append((machine.run(registers),tuple(machine.faults)))
                values.append(r.counts())
            require(outputs[0]==outputs[1],"unequal terminal state",site,n)
            detailed=theory.diff(*values)
            delta=detailed[:5]
            if n>=angle.SIGN:
                kind="fault" if outputs[0][1] else "signed"
                require(delta[3]==0,"division count changed",site,n)
                if d:
                    require(delta==prior.delta(prior.d_cost(models,"signed",0))[:5],"signed D prefix")
                else:
                    upper=theory.negative(values[0][3])
                    require(all(a<=b for a,b in zip(delta,upper,strict=True)),"signed bound",site,n)
            elif d:
                kind,steps=prior.partition(n)
                expected=[side[:5] for side in prior.d_cost(models,kind,steps)]
                require([v[:5] for v in values]==expected and
                        detailed==prior.delta(prior.d_cost(models,kind,steps)),"D linked counts",n,values,expected)
            elif n<2:
                kind="skip"
                require(values[0]==values[1],"identity cost",site,n,values)
            else:
                kind,k,t=theory.counts(n)
                expected=[theory.stock(site,n>=theory.WORD,k),theory.trial(site,kind,t)]
                require([v[:5] for v in values]==expected,"linked counts",site,n,values,expected)
                if n<=2*100453**2:
                    require(values[0][5:]==(0,0,k if n>=angle.WORD else 0,0) and
                            values[1][5:]==(0,0,0,0),"folded division or product class",site,n,values)
            costs[kind]+=1
            if n in (0,1,2,9,31,32,2**32-1,2**32,prior.LO,prior.HI-1,prior.HI,10090805209,
                     10259461469,angle.SIGN-1,angle.SIGN,angle.MOD-1):
                examples[str(n)]=dict(kind=kind,stock=values[0],candidate=values[1],delta=detailed)
            checks.update(pack("<Q18I",n,*values[0],*values[1]))
            for _,recorder in runs:
                checks.update(pack("<I",len(recorder.visits)))
                for pc in recorder.visits:
                    checks.update(pack("<IB",pc,recorder.ops[pc][1]))
        answer[site]=dict(observed=dict(costs),digest=checks.hexdigest(),examples=examples)
    return answer


def callers(stock,image,hot):
    base=complete.old.Complete(stock,"O",None)
    product=complete.D2(image,"W",None)
    programs=[(base,Recorder(stock)),(product,Recorder(image))]
    for engine,observed in programs:
        observed.bind(engine.vm)
    templates=actor.legacy(stock,64,9281)
    first=templates[5]
    stable=routes.controls(stock)["synthetic_d"]
    cases={"independent":(first,"a",(3,-angle.QUARTER)),
           "same_abc":(first,"a",(9223372036854640087,)*2),
           "folded_abc":(first,"a",(0,0)),
           "same_all":(stable[0],None,None),"folded_all":(stable[1],None,None)}
    elementary=set(cases)
    cases.update(B2=(templates[1],"b",(1,1-angle.QUARTER)),
                 C2=(templates[1],"c",(1,1-angle.QUARTER)),
                 zero=(templates[0],"d",(0,-angle.QUARTER)),
                 wide19=(templates[0],"d",(71463,-angle.QUARTER)),
                 wide21=(templates[0],"d",(angle.QUARTER,0)),
                 wrap20=(templates[0],"d",(9223372036854620780,)*2),
                 wrap21=(templates[0],"d",(9223372036854630067,)*2))
    results={}
    models=json.loads((precise.HERE/"proof-v27dc.json").read_bytes())["costs"]["models"]
    for label,(sample,site,words) in cases.items():
        outputs=[]
        costs=[]
        sequences=[]
        for engine,r in programs:
            r.visits.clear()
            outputs.append(engine.execute(sample,site,words))
            costs.append(r.counts())
            sequences.append([(s,n) for s,n,_,_ in engine.events_five])
        require(outputs[0]==outputs[1] and sequences[0]==sequences[1] and
                actor.first_difference(base.events,product.events) is None and
                base.snapshots==product.snapshots,"different parent observations",label)
        helpers=sum(r[0]=="wave" for r in base.events)
        require(helpers in (2,4) and (label not in elementary or helpers==2),"helper calls",label,helpers)
        visible=[(s,n) for s,n in sequences[0] if s!="e"]
        if label in elementary:
            require(len(visible)==1 and visible[0][0]==(site or "d"),"different site",label)
        if site:
            chosen=angle.pair(*words)
            require([n for s,n in visible if s==site]==([chosen] if chosen else []),"wrong reading")
        expected=tuple(v*helpers for v in (*hot,3,1,0,0))
        for s,n in visible:
            if s=="d":
                part=prior.delta(prior.d_cost(models,*prior.partition(n)))
            else:
                part=theory.delta(s.upper(),n)+(0,0,-prior.rounds(n) if n>=angle.WORD else 0,0)
            expected=theory.add(expected,part)
        delta=theory.diff(*costs)
        require(delta==expected,"full trace counts differ",label,delta,expected)
        results[label]=dict(input=words,actual=sequences[0],helpers=helpers,stock=costs[0],candidate=costs[1],
                            delta=delta[:5],detail=delta,all_events=len(base.events),observed=actor.fingerprint(outputs[0]))
    return results


def audit(stock,image):
    require(__debug__ and build.digest(stock)==ORIGINAL and build.digest(image)==angle_product.PRODUCT,"image")
    measured=components(stock,image)
    hot=theory.diff(measured["direct"]["stock"],measured["direct"]["candidate"])
    return dict(stock=ORIGINAL,candidate=angle_product.PRODUCT,earlier=precise.build_hash(theory.FILE),
                cost=precise.build_hash(prior.FILE),components=measured,roots=roots(stock,image),
                parents=callers(stock,image,hot))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    for name in ("stock","image"):
        cli.add_argument(name,type=Path)
    args=cli.parse_args()
    print(json.dumps(audit(args.stock.read_bytes(),args.image.read_bytes()),sort_keys=True,indent=1))
