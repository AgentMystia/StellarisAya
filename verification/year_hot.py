"""Check the modifier scan experiment against the unmodified parent functions."""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from random import Random
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, angle_product, build, fourth_cost, unwind
from patcher.year_hot import BRANCHES, SITES, TARGETS, construct, economy_parts, unchanged
from . import (blocks, contracts, countdown, marker_visibility, page_scan, page_scan_paths,
               scan_interference, scan_refinement as scans, serial_vectors)
from .root_flow import require


MASK = (1<<64)-1
KEY = 0xb471fad3
MATCH,OTHER = (i.to_bytes(4,"little") for i in (KEY,KEY^7))
PARENTS = dict(ship_a=0x1ca2ae0,ship_b=0x1ca2ae0,combine=0xa37c90,scale=0xa37fc0)


def original(raw,name):
    with patch.object(countdown,"SITES",SITES):
        return countdown.original(raw,name)


def layout(body,width):
    reads = [i for i,op in enumerate(body) if countdown.memory(op)]
    require(len(reads)==width+1 and body[reads[0]].address%32==0,"missing aligned loop")
    group = reads[:-1]
    start = body[group[0]].address
    end = body[group[-1]+2].address
    jumps = [body[k+1] for k in group]
    require(all(i.mnemonic=="je" and i.size==2 for i in jumps),"long match branch")
    targets = [scans.immediate(i) for i in jumps]
    require(all(k==group[0]+2*i for i,k in enumerate(group)) and
            len(set(targets))==width and min(targets)<start<end<=max(targets),
            "unexpected lane layout")
    tail = body[group[-1]+2:group[-1]+7]
    require([i.mnemonic for i in tail]==["add","test","je","sub","jae"] and
            scans.immediate(tail[-1])==start,"unexpected steady back edge")
    return dict(short_matches=len(jumps),before=sum(t<start for t in targets),
                beginning=hex(start),loop=tail[-1].address+tail[-1].size-start)


def proof(raw,image,width,*,motion=None,economy=None):
    require(__debug__ and build.digest(raw)==ORIGINAL and width in (8,16),"unrecognized control")
    stock,trial = [ELFFile(BytesIO(data)) for data in (raw,image)]
    unchanged(motion if motion is not None else raw,image,economy)
    frames = unwind.index(stock)
    base,cfi = unwind._info(stock)
    extra = scans.extensions(trial)
    require(unwind.index(trial)[:len(frames)]==frames,"old unwind entries changed")
    if motion is not None:
        require(build.digest(motion)==angle_product.PRODUCT,"unrecognized parent")
        old = ELFFile(BytesIO(motion))
        a,fde = unwind._info(old)
        rule = fde._parse_entry_at(dict(unwind.index(old))[build.CODE]-a)
        helper = extra.pop(build.CODE)
        stop = build.CODE+fourth_cost.PLAN.width
        require(helper["address_range"]==rule["address_range"]==stop-build.CODE and
                image[build.CODE:stop]==motion[build.CODE:stop] and
                all(unwind._state(helper,k)==unwind._state(rule,k) for k in range(build.CODE,stop)),
                "M helper or frame changed")
    for part in (economy or {}).values():
        _,entry = frames[bisect_right(frames,(part.head,1<<64))-1]
        origin = unwind._state(cfi._parse_entry_at(entry-base),part.head)
        desc = extra.pop(part.start)
        require(desc["address_range"]==len(part.body) and
                all(unwind._state(desc,x)==origin for x in range(part.start,part.stop)),
                "different query frame",part.name)
    require(set(extra)==set(TARGETS.values()),"wrong set of auxiliary entries")
    rows,specs,parents,helpers = {},{},{},[]
    for name,(_,first,_,hit,miss) in SITES.items():
        _,pc,stop,_,_ = BRANCHES[name]
        old,spec,after = original(raw,name)
        require(old[3].address==pc and old[4].address+old[4].size==stop and
                [i.mnemonic for i in old[:5]]==["cmp","je","add","cmp","jne"] and
                scans.immediate(old[4])==first and raw[first:pc]==image[first:pc],
                "changed first comparison",name)
        head = scans.instructions(image,first,stop)
        target = TARGETS[name]
        require(len(head)==4 and head[-1].address==pc and head[-1].mnemonic=="jmp"
                and scans.immediate(head[-1])==target,"wrong redirect",name)
        fde = extra[target]
        last = target+fde["address_range"]
        require(fde["initial_location"]==target and scans.covered(trial,target,last),"unmapped helper")
        code = scans.instructions(image,target,last)
        helpers.append(code)
        a,entry = frames[bisect_right(frames,(first,1<<64))-1]
        parent = cfi._parse_entry_at(entry-base)
        b = a+parent["address_range"]
        require(a==PARENTS[name] and a<=first<after<=b,"wrong parent",name)
        parents.setdefault((a,b),{})[first] = (spec,after,hit,miss)
        rule = unwind._state(parent,pc)
        require(all(unwind._state(parent,t.address)==rule for t in old) and
                all(unwind._state(fde,k)==rule for k in range(target,last)),"changed stack recovery")
        specs[name] = spec
        rows[name] = dict(parent=[hex(a),hex(b)],head=hex(first),body=hex(target),bytes=last-target,
                          lanes=width,arbitrary_cursor=True,layout=layout(code,width),
                          original=countdown.proof(old,spec,hit,miss,"O"),
                          trial=page_scan_paths.prove(head,code,spec,hit,miss,"W"+str(width)))
    with patch.object(page_scan,"SITES",SITES):
        edges = page_scan.incoming(raw,image,(stock,trial),parents,helpers,rows)
    return dict(sites=rows,edges=edges,pages=page_scan_paths.pages(width)),specs,helpers


def state_for(spec,addr,q,e):
    state = blocks.registers(Random(27144646))
    state.update({spec.base:(addr-q)&MASK,spec.cursor:q,spec.limit:e,
                  contracts.register(spec.key):KEY|(0x89abcdef<<32),"eflags":0xad7})
    return state


def execute(g,name,spec,addr,content,q,e):
    g.configure(name)
    stop,events,_ = serial_vectors.run(g,state_for(spec,addr,q,e),addr,content)
    return stop,events,{k:g.uc.reg_read(v) for k,v in blocks.REG.items()}


def test_guards(guests,name,spec,width):
    """Exact fault PC, register image and data access order, even on split loads."""
    _,first,_,hit,_ = SITES[name]
    totals = Counter()
    for n in (*range(3*width+3),80,118,206,1023,1024,1025):
        for rem in range(4):
            addr = blocks.END-4*n-rem
            data = OTHER*n+OTHER[:rem]
            for q in (0,1<<32,MASK-3):
                e = (q+4*(n+width+1))&MASK
                left,right = [execute(g,name,spec,addr,data,q,e) for g in guests]
                require(left==right and left[0] is None and left[2]["rip"]==blocks.B+first and
                        left[2][spec.cursor]==(q+4*n)&MASK,"fault",name,n,rem,q)
                totals["signal"] += 1
            if n:
                data = OTHER*(n-1)+MATCH+OTHER[:rem]
                left,right = [execute(g,name,spec,addr,data,0,4*(n+width)) for g in guests]
                require(left==right and left[0]==hit,"late match",name,n,rem)
                totals["late_match"] += 1
    return dict(totals)


def publish(guests,name,spec,width):
    """Swap adjacent keys strictly between reads, including at the group boundary."""
    stats = Counter()
    n = 2*width+3
    for pos in range(1,n-1):
        addr = blocks.HEAP+2048+(pos%2)*4
        state = state_for(spec,addr,0,4*n)
        before = OTHER*(pos+1)+MATCH+OTHER*(n-2-pos)
        after = OTHER*pos+MATCH+OTHER*(n-1-pos)
        for cut,index,label in ((pos-1,pos,"left"),(pos,n,"none"),(pos+1,pos+1,"right")):
            outcomes = []
            for g in guests:
                pc,_,data = scan_interference.observe(g,SITES[name],state,addr,before,cut*4,
                                                     MATCH+OTHER,destination=pos*4)
                regs = {k:g.uc.reg_read(v) for k,v in blocks.REG.items()}
                require(pc==SITES[name][3 if index<n else 4] and regs[spec.cursor]==index*4 and
                        data==after and g.trace==[(uc.UC_MEM_READ,addr+4*i,4)
                            for i in range(min(n,index+1))],"incorrect observed match",name,pos,cut)
                outcomes.append((pc,regs))
            require(outcomes[0]==outcomes[1],"different observation",name,pos,cut)
            stats[label] += 1
    return dict(stats)


def negatives(raw,image,name,spec,body,width):
    """A single bit must change a concrete normal or exceptional outcome."""
    read = [i for i,t in enumerate(body) if countdown.memory(t)]
    branch = body[read[0]+1]
    address = body[read[1]]
    mask, = [op for op in body if op.mnemonic=="test" and op.operands[1].imm==4096-4*width]
    first = scans.immediate(branch)
    restore = next(op for op in body if op.address>first and op.mnemonic=="lea")
    require(restore.reg_name(restore.operands[0].reg)==spec.limit and branch.size==2,
            "wrong hit repair",name)
    base = blocks.HEAP+0x1000
    data = OTHER+MATCH+OTHER*width
    controls = (("hit",branch,0,1,base,data),
                ("next",address,address.disp_offset,4,base,OTHER*2+MATCH+OTHER*width),
                ("end",restore,restore.disp_offset,4,base,data),
                ("page",mask,mask.imm_offset,2*width,blocks.END-4,OTHER))
    ref = serial_vectors.guest(raw,SITES)
    out = {}
    for key,op,off,bit,addr,values in controls:
        g = serial_vectors.guest(image,SITES)
        at = op.address+off
        g.uc.mem_write(blocks.B+at,bytes([image[at]^bit]))
        expected,broken = [execute(machine,name,spec,addr,values,0,(width+2)*4)
                           for machine in (ref,g)]
        require(broken!=expected,"missed corruption",name,key)
        if key=="page":
            require(broken[0] is expected[0] is None and broken[2]["rip"]!=expected[2]["rip"],
                    "wrong page control")
        out[key] = dict(at=hex(at),stops=[expected[0],broken[0]],reads=[len(expected[1]),len(broken[1])],
                        changed=[k for k in blocks.REG if expected[2][k]!=broken[2][k]])
    return out


def merge_calls(raw,image):
    """Keep the real merge, both insertion helpers, marker, clear and text consumer."""
    callers = [marker_visibility.Schedule(data) for data in (raw,image)]
    stats = Counter()
    for n in (0,1,7,8,15,16,17,31,32,33,47):
        for scale in (100000,200000):
            marker = marker_visibility.SITES[scale][0]
            mask = marker_visibility.marker_mask(raw,marker)
            for mode in ("existing_key","first_mark","already_clear"):
                observations = []
                for machine in callers:
                    machine.prefix = n
                    events = []
                    def event(vm,kind,addr,size,value,_):
                        if kind==uc.UC_MEM_WRITE:
                            entry = (kind,addr,size,value&((1<<(8*size))-1))
                        else:
                            entry = (kind,addr,size,bytes(vm.mem_read(addr,size)))
                        events.append(entry)
                    watch = machine.u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,event)
                    try:
                        row = machine.pair(597,scale,mode,mask)
                    finally:
                        machine.u.hook_del(watch)
                    observations.append((row,events))
                require(observations[0]==observations[1],"different merge trace",n,scale,mode)
                row,events = observations[0]
                stats["full_calls"] += 1
                stats["paired_data_events"] += len(events)
                stats["distinct_text"] += int(row["early"]["text"]!=row["late"]["text"])
                stats["markers"] += sum(x["write"] is not None for x in row["marker"])
    require(stats["distinct_text"]>0 and stats["markers"]>0,"inactive marker controls")
    return dict(stats)


def check(raw,image,width,*,motion=None,economy=None):
    record,specs,helpers = proof(raw,image,width,motion=motion,economy=economy)
    with patch.object(build,"PRECISE_SCANS",SITES):
        record["boundaries"] = scans.boundary_runs(raw,image,specs,record["sites"])
    require(not record["boundaries"]["first_fault_context"],"first load register difference")
    guests = [serial_vectors.guest(b,SITES) for b in (raw,image)]
    for (name,spec),body in zip(specs.items(),helpers,strict=True):
        row = record["sites"][name]
        row["guards"] = test_guards(guests,name,spec,width)
        row["publish"] = publish(guests,name,spec,width)
        row["negative"] = negatives(raw,image,name,spec,body,width)
    record.update(original=ORIGINAL,base=build.digest(motion if motion is not None else raw),
                  candidate=build.digest(image),width=width,merge=merge_calls(raw,image))
    if economy:
        from verification import economy_dual
        record["economy_binding"] = economy_dual.manifest(economy)
    return record


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--motion",type=Path)
    cli.add_argument("--economy",choices=("B8","B16"),help="optional paired economy layout binding")
    cli.add_argument("--native",action="store_true",help="also run untimed Linux parent and signal checks")
    cli.add_argument("--width",type=int,choices=(8,16),default=16)
    args = cli.parse_args()
    raw = args.original.read_bytes()
    motion = args.motion.read_bytes() if args.motion else None
    parts = economy_parts(raw,args.economy)
    trial = construct(raw,args.output,args.width,motion=motion,economy=parts)
    record = check(raw,trial,args.width,motion=motion,economy=parts)
    with (args.output/"year_hot.json").open("x") as file:
        print(json.dumps(record,sort_keys=True,indent=1),file=file)
    print(record["candidate"],record["boundaries"],record["merge"],flush=True)
    if args.native:
        from benchmarks.year_hot import validate
        sources = {"O":(args.original,ORIGINAL)}
        if args.motion:
            sources["M"] = args.motion,angle_product.PRODUCT
        sources[f"Y{args.width}"] = args.output/"stellaris",record["candidate"]
        validate(args.output.resolve()/"native",sources)


if __name__=="__main__":
    main()
