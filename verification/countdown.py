"""Prove the next observable read or normal exit of each countdown body."""
from argparse import ArgumentParser
from bisect import bisect_right
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,unwind
from patcher.countdown import ENTRIES,SITES,VARIANTS,construct
from . import scan_refinement as scans,scan_interference,serial_vectors,blocks
from .register_machine import (Arena,DIS,State,compare,conjunction,inv,mismatches,summary,walk,word)
from .root_flow import require


class Frame(State):
    def copy(self):
        return Frame(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        return inv(super().condition("jb")) if op=="jae" else super().condition(op)


def add(x,y):
    return f"(bvadd {x} {y})"


def sub(x,y):
    return f"(bvsub {x} {y})"


def memory(op):
    return op.mnemonic=="cmp" and op.operands[0].type==X86_OP_MEM


def program(body):
    code={}
    for i in body:
        if i.mnemonic=="nop":
            # Only decoded NOPs are normalized, retaining length and address.
            require(i.id and set(i.prefix)<={0,0x66,0x2e},"alignment instruction")
            code[i.address]=SimpleNamespace(address=i.address,size=i.size,prefix=(),mnemonic="nop",operands=())
        else:
            require(i.mnemonic in ("mov","add","sub","cmp","test","lea","jb","jae","je","jne","jmp"),
                    "unmodelled instruction",i.mnemonic)
            code[i.address]=i
    return code


def proof(body,spec,hit,miss,key,*,negative=False):
    """Induction at each read. The key and value are unconstrained 32-bit words."""
    width=0 if key=="O" else int(key[1:])
    pointer=key.startswith("P")
    size=width*4
    code=program(body)
    reads=[i for i in body if memory(i)]
    require(len(reads)==width+1 and spec.step==4 and spec.scale==1,"read count")
    scalar=reads[-1].address
    group=reads[0].address
    require(width==0 or body[0].address+32==group,"changed hot position")
    cuts={i.address for i in reads}|{hit,miss}
    p,e,b=spec.cursor,spec.limit,spec.base
    span=word(size)
    zero=word(0)
    ok=f"(= fetched {word(spec.key,32) if isinstance(spec.key,int) else State.entry().reg(spec.key)})"

    def model(cursor,limit,*,exit=False):
        s=State.entry()
        s.gpr.update({p:cursor,e:limit})
        return Frame(s.gpr,compare(zero,zero) if exit else {})

    def full(q):
        return conjunction(f"(bvule {q} {e})",f"(bvuge {sub(e,q)} {span})")

    def encoded(q):
        return model(add(b,q) if pointer else q,sub(sub(e,q),span))

    actions={}
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        errors=[]
        def edge(label,start,state,cases,domain="true",wrong_address="false"):
            traces=walk(a,code,start,cuts,state)
            error=mismatches(traces,cases)
            term=conjunction(domain,f"(or {wrong_address} {error})")
            actions[label]=summary(traces)
            if negative:
                errors.append(term)
            else:
                a.check(label,term)
        if width:
            initial=State.entry()
            normal=conjunction(f"(= {p} {zero})",full(p))
            edge("entry",body[0].address,Frame(initial.gpr,initial.flags),
                 {group:(normal,encoded(p)),scalar:(inv(normal),model(p,e))})
        for lane,op in enumerate(reads):
            tail=lane==width
            before=model(p,e) if tail else encoded(p)
            index=p if tail else add(p,word(4*lane))
            mem,keyop=op.operands
            m=mem.mem
            require(mem.size==4 and not any(op.prefix) and op.addr_size==8 and not m.segment and m.base,
                    "read width or segment")
            address=before.gpr[op.reg_name(m.base)]
            if m.index:
                operand=before.gpr[op.reg_name(m.index)]
                address=add(address,f"(bvmul {operand} {word(m.scale)})")
            address=add(address,word(m.disp))
            mismatch=f"(distinct {address} {add(b,index)})"
            target=scans.needle(op,keyop)
            operand=word(target,32) if isinstance(target,int) else before.reg(target)
            before.flags=compare("fetched",operand,32)
            exits={hit:(ok,model(index,e,exit=True))}
            if tail:
                advance=add(p,word(4))
                remaining=f"(distinct {advance} {e})"
                exits.update({miss:(conjunction(inv(ok),inv(remaining)),model(advance,e,exit=True)),
                              scalar:(conjunction(inv(ok),remaining),model(advance,e))})
            elif lane+1<width:
                exits[reads[lane+1].address]=(inv(ok),encoded(p))
            else:
                advance=add(p,span)
                remainder=f"(distinct {e} {advance})"
                exits.update({group:(conjunction(inv(ok),full(advance)),encoded(advance)),
                              miss:(conjunction(inv(ok),inv(remainder)),model(advance,e,exit=True)),
                              scalar:(conjunction(inv(ok),remainder,inv(full(advance))),model(advance,e))})
            edge("tail" if tail else str(lane),op.address+op.size,before,exits,
                 "true" if tail else full(p),mismatch)
        if negative:
            a.check("changed","(or "+" ".join(errors)+")","sat")
        return dict(answers=a.answers,paths=actions,top=hex(group),scalar=hex(scalar))


def original(raw,name):
    _,pc,_,hit,miss=SITES[name]
    seq=list(DIS.disasm(raw[pc:pc+48],pc,count=5))
    stop=seq[-1].address+seq[-1].size
    if stop!=miss:
        jump=next(DIS.disasm(raw[stop:stop+15],stop,count=1))
        require(jump.mnemonic=="jmp" and scans.immediate(jump)==miss,"scalar exit")
        seq.append(jump)
        stop+=jump.size
    spec=scans.inputs(seq)
    return seq,spec,stop


def negatives(raw,image,seq,spec,name,key):
    from random import Random
    hit,miss=SITES[name][3:]
    w=int(key[1:])
    begin=seq[0].address
    end=seq[-1].address+seq[-1].size
    match=spec.key if isinstance(spec.key,int) else 0xab5432ac
    loads=[i for i in seq if memory(i)]
    index=seq.index(loads[0])
    successes=seq[index+1]
    carry,=[i for i in seq if i.mnemonic=="jae"]
    increment,=[i for i in seq if i.mnemonic=="add" and i.reg_name(i.operands[0].reg)==spec.cursor
                and i.operands[1].imm==4*w]
    restore=[i for i in seq if i.mnemonic=="lea" and i.reg_name(i.operands[0].reg)==spec.limit][-1]
    flags=seq[-2]
    require(flags.mnemonic=="cmp" and flags.op_str==f"{spec.cursor}, {spec.cursor}" and
            flags.bytes[1]==0x39 and spec.limit=="rcx","unexpected flag restoration")
    # Change the second operand of the final self-comparison to the limit.
    corrupt=(flags.bytes[2]&0x38)^0x08
    tests=(("early",successes,successes.imm_offset-1,1,w,0),
           ("borrow",carry,carry.imm_offset-1,1,w,-1),
           ("cursor",increment,increment.imm_offset,1,2*w,w),
           ("address",loads[1],loads[1].disp_offset,4,w,1),
           ("restore",restore,restore.disp_offset,1,w,0),
           ("flags",flags,2,corrupt,w,1))
    baseline=serial_vectors.guest(raw,SITES)
    baseline.configure(name)
    state=blocks.registers(Random(27144646))
    if not isinstance(spec.key,int):
        state["rbp"]=match
    results={}
    for label,op,offset,delta,n,k in tests:
        location=op.address+offset
        chunk=bytearray(image[begin:end])
        chunk[location-begin]^=delta
        body=list(DIS.disasm(bytes(chunk),begin))
        require([(i.address,i.size) for i in seq]==[(i.address,i.size) for i in body],"bad probe extent")
        check=proof(body,spec,hit,miss,key,negative=True)
        changed=serial_vectors.guest(image,SITES)
        changed.configure(name)
        changed.uc.mem_write(blocks.B+begin,bytes(chunk))
        start=blocks.END-4*n
        data=bytearray(4*n)
        if k>=0:
            data[4*k:4*k+4]=match.to_bytes(4,"little")
        state.update({spec.base:start,spec.cursor:0,spec.limit:4*n})
        a,b=[serial_vectors.run(g,state,start,bytes(data)) for g in (baseline,changed)]
        require(a[0]==(miss if k<0 else hit) and a!=b,"control did not change behavior",name,label)
        results[label]=dict(at=hex(location),test=check["answers"]["changed"],n=n,first=k,
                            reads=[len(a[1]),len(b[1])],outcomes=[a[0],b[0]],
                            changed=[r for r in blocks.REG if a[2].get(r)!=b[2].get(r)])
    return results


def publications(raw,image,specs,width):
    """Move the only match within the group, across its end and into the scalar tail."""
    from random import Random
    machines=[serial_vectors.guest(b,SITES) for b in (raw,image)]
    records={}
    for name,site in SITES.items():
        spec=specs[name]
        bits=spec.key if isinstance(spec.key,int) else 0x5a891234
        match=bits.to_bytes(4,"little")
        other=(bits^15).to_bytes(4,"little")
        state=blocks.registers(Random(27144646))
        if not isinstance(spec.key,int):
            state["rbp"]=bits
        n=2*width+3
        counts={"left":0,"none":0,"right":0}
        for pos in range(1,n-1):
            # The two adjacent words in each publication occupy one aligned qword.
            addr=blocks.HEAP+256+(4 if pos%2 else 0)
            state.update({spec.cursor:0,spec.limit:n*4,spec.base:addr})
            initial=other*(pos+1)+match+other*(n-2-pos)
            for cut,hit,result in ((pos-1,pos,"left"),(pos,n,"none"),(pos+1,pos+1,"right")):
                rows=[]
                for vm in machines:
                    pc,regs,after=scan_interference.observe(vm,site,state,addr,initial,cut*4,
                                                          match+other,destination=pos*4)
                    require(after==other*pos+match+other*(n-1-pos),"publication state")
                    require(pc==site[3 if hit<n else 4] and regs[spec.cursor]==4*hit,
                            "first visible match",name,pos,cut)
                    require(len(vm.trace)==min(hit+1,n),"incorrect read count")
                    rows.append((vm.trace.copy(),[vm.uc.reg_read(r) for r in blocks.REG.values()]))
                require(rows[0]==rows[1],"publication history",name,pos,cut)
                counts[result]+=1
        records[name]=counts
    return records


def verify(raw,image,key,*,controls=True):
    require(__debug__ and build.digest(raw)==ORIGINAL and key in VARIANTS,"trial identity")
    left,right=[ELFFile(BytesIO(x)) for x in (raw,image)]
    frames=unwind.index(left)
    start,parser=unwind._info(left)
    additions=scans.extensions(right)
    require(set(additions)==set(ENTRIES.values()),"unexpected helper")
    current=build.RX_START
    specs,details,table,mutants,extras={},{},{},{},{}
    for name,(_,pc,cut,hit,miss) in SITES.items():
        require(current<=pc and raw[current:pc]==image[current:pc],"unexpected modified caller")
        current=cut
        stock,spec,stop=original(raw,name)
        specs[name]=spec
        lo,slot=frames[bisect_right(frames,(pc,1<<64))-1]
        original_frame=parser._parse_entry_at(slot-start)
        hi=lo+original_frame["address_range"]
        table.setdefault((lo,hi),{})[pc]=(spec,stop,hit,miss)
        entry=ENTRIES[name]
        branch=scans.instructions(image,pc,cut)
        require(branch[0].mnemonic=="jmp" and scans.immediate(branch[0])==entry and
                all(i.mnemonic=="nop" for i in branch[1:]) and image[cut:stop]==raw[cut:stop],
                "unexpected caller suffix")
        frame=additions[entry]
        end=entry+frame["address_range"]
        require(frame["initial_location"]==entry and scans.covered(right,entry,end),"unmapped body")
        body=scans.instructions(image,entry,end)
        require(unwind._state(original_frame,pc)==unwind._state(frame,entry) and
                all(unwind._state(frame,i.address)==unwind._state(frame,entry) for i in body),
                "different stack rules")
        details[name]=dict(entry=hex(pc),body=hex(entry),bytes=end-entry,lanes=int(key[1:]),
                           arbitrary_cursor=True,stock=proof(stock,spec,hit,miss,"O"),
                           candidate=proof(body,spec,hit,miss,key))
        if controls:
            mutants[name]=negatives(raw,image,body,spec,name,key)
        extras[entry]=body
    require(raw[current:build.RX_END]==image[current:build.RX_END],"changed original executable bytes")
    control={}
    for label,data,elf in (("original",raw,left),("trial",image,right)):
        code,allowed,protected={},set(),set()
        if label=="trial":
            for body in extras.values():
                require(body[-1].mnemonic=="jmp","missing terminal")
                for i in body:
                    code[i.address]=i
                    protected.add(i.address)
                    allowed.add(i.address)
        for (lo,hi),entries in table.items():
            require(scans.covered(elf,lo,hi),"missing caller")
            enclosing=scans.instructions(data,lo,hi)
            code.update({op.address:op for op in enclosing})
            for pc,(_,stop,_,_) in entries.items():
                use,facts=scans.entry(enclosing,entries,pc)
                name=next(k for k,v in SITES.items() if v[1]==pc)
                require(details[name].setdefault("upstream",facts)==facts,"changed upstream facts")
                protected.update(use)
                for address in use-entries.keys():
                    op=code[address]
                    require(bytes(op.bytes)==raw[address:address+op.size],"changed upstream instruction")
                for i in enclosing:
                    if pc<=i.address<stop:
                        protected.add(i.address)
                        allowed.add(i.address)
                    elif i.mnemonic.startswith("j") and scans.immediate(i) in use:
                        allowed.add(i.address)
        control[label]=scans.direct(data,elf,code,protected,allowed)
    with patch.object(build,"PRECISE_SCANS",SITES):
        runs=scans.boundary_runs(raw,image,specs,details)
    return dict(original=ORIGINAL,candidate=build.digest(image),key=key,sites=details,
                boundaries=runs,controls=mutants,edges=control,
                publications=publications(raw,image,specs,int(key[1:])))


def build_and_verify(source,folder,key):
    data=source.read_bytes()
    image=construct(data,folder,key)
    report=verify(data,image,key)
    out=(json.dumps(report,sort_keys=True,indent=1)+"\n").encode()
    with (folder/"countdown.json").open("xb") as f:
        f.write(out)
    return report


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("directory",type=Path)
    cli.add_argument("versions",nargs="+",choices=VARIANTS)
    args=cli.parse_args()
    for ver in args.versions:
        outcome=build_and_verify(args.original,args.directory/ver,ver)
        print(ver,outcome["candidate"],outcome["boundaries"]["normal"],flush=True)
