"""Prove Rb's positive-divisor retry and both original #DE classes."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack,iter_unpack
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, build, composed, inplace, quadratic_roots as baseline, signed_retry as candidate, unwind
from . import blocks, bridge_layout as layout, bridge_roots as bridge, guarded_roots as prior
from . import inplace_closure, mutation_refinement_roots as roots, piecewise_native, quadratic_roots as q
from . import root_dispatch as both, root_dispatch_cb as parent, split_paths, split_roots as shared
from .root_flow import END, LOOPS, START, require, take


SITE = parent.SITE
HOT = parent.TAIL-5
WIDE = parent.WIDE
RETRY = build.CODE+960
SIGNED = RETRY+8
COLD = 0x38298e2
LENGTH = 27
OLD_DIV = WIDE+5
FORCED = ((-1,2),(-3,2),(-4,2),(-6,2),(-8,2),(-10,2),(-1,17),
          (-roots.SIGN,1),(-roots.SIGN,3037000497),(-roots.SIGN,3037000498),
          (-roots.SIGN,3037000499),(-roots.SIGN,3037000500),(-roots.SIGN,roots.SIGN-1))


class Profile(q.Profile):
    @staticmethod
    def specification(site):
        spec=q.Profile.specification(site)
        if site=="root_c":
            spec["retry_b"]=["mov rsi, rdx","mov rax, rcx","cqo","idiv rsi","add rax, rsi",
                             "mov rdx, rax","sar rdx, 1","jg @retry_b",f"jmp {COLD:#x}"]
        return spec

    @staticmethod
    def cuts(body):
        name = body[0].address
        if name==build.CODE+640:
            require(body[-9].address==RETRY and body[-6].address==SIGNED and
                    body[-1].address==RETRY+22,"adjacent B retry")
            return q.Profile.cuts(body[:-9])
        result=q.Profile.cuts(body)
        if name==build.CODE+320:
            result["signed_retry"]=RETRY
        return result

    @staticmethod
    def gates(image,site,positions):
        if site!=SITE:
            return q.Profile.gates(image,site,positions)
        require(positions["cold"]==COLD,"B nonpositive continuation")
        jumps=parent.Profile.gates(image,site,positions,retry=RETRY)
        return jumps | {RETRY+22:COLD}


def projection(raw,previous,image,details):
    """Reassemble the 27-byte loop independently using Q's own operands."""
    require(RETRY==0x3829a40 and HOT==0x1c2bba6,"addresses")
    take(layout.DIS,previous,HOT,"mov rsi, rdx",f"jmp {WIDE:#x}")
    require(image[build.RX_START:HOT]==previous[build.RX_START:HOT] and
            image[HOT+5:RETRY]==previous[HOT+5:RETRY],"unlisted executable change")
    require(image[HOT:HOT+5]==b"\xe9"+pack("<i",RETRY-HOT-5),"redirect")
    body=(previous[HOT:HOT+3]+previous[WIDE:WIDE+11]+previous[WIDE+17:WIDE+23]+
          bytes.fromhex("7f ea e9")+pack("<i",COLD-RETRY-LENGTH))
    require(len(body)==LENGTH and image[RETRY:RETRY+LENGTH]==body,"unexpected retry instructions")
    code=list(layout.DIS.disasm(image[START:END],START))
    for item in details.values():
        address=item["start"]
        code.extend(layout.DIS.disasm(image[address:address+item["size"]],address))
    jumps={}
    for ins in code:
        if not (ins.group(CS_GRP_JUMP) or ins.mnemonic=="call"):
            continue
        op=ins.operands[0]
        if op.type!=X86_OP_IMM:
            require(ins.mnemonic=="call","indirect branch",ins.address)
            continue
        if RETRY<=op.imm<RETRY+LENGTH or op.imm==COLD:
            jumps[ins.address]=op.imm
    require(jumps=={HOT:RETRY,RETRY+20:RETRY,WIDE+23:COLD,RETRY+22:COLD},"retry coverage",jumps)
    # The extra instructions use C's FDE. Check B's own caller, branch
    # and continuation have the same CFA and slots as the original C.
    original=ELFFile(BytesIO(raw))
    base,info=unwind._info(original)
    frame=info._parse_entry_at(dict(unwind.index(original))[START]-base)
    rule=unwind._state(frame,LOOPS[SITE][1])
    require(rule[0]==128 and all(unwind._state(frame,a)==rule for a in
            (HOT,WIDE,OLD_DIV,parent.TAIL,LOOPS["root_c"][1])),"B/C recovery")
    return dict(address=hex(RETRY),length=LENGTH,divider=hex(SIGNED),cfa=rule[0],
                slots={str(k):v for k,v in rule[1].items()},jumps={hex(k):hex(v) for k,v in jumps.items()})


class Arithmetic(q.Arithmetic):
    @staticmethod
    def proof():
        # m=-n in [1,2^63]. The first two steps are guaranteed positive.
        bound=1<<62
        transitions=[]
        for _ in range(2):
            qmax=roots.SIGN//bound
            require(bound-qmax>=2,"positive initial divisor")
            lower=(bound-qmax)//2
            transitions.append([bound,qmax,lower])
            bound=lower
        require(bound==(1<<60)-3,"minimum second result")
        return dict(parent=q.Arithmetic.proof(),positive=transitions,
                    induction=roots.induction(),first_trap=hex(OLD_DIV))


def values():
    # Use the original fault, quotient and sign boundaries, plus the two
    # complete signed distributions of the registered benchmark.
    return (sorted({v for v in shared.samples() | parent.EXTRAS if v>=roots.SIGN}
                   | set(range(roots.SIGN+1000,roots.SIGN+1208))
                   | set(range(roots.WORD-1001,roots.WORD-793))))


def inspect_signed(raw,previous,image,details,*,prior_retry=False,entry_change=2,site=SITE):
    reg,base,_,wide,*_=LOOPS[site]
    old_div=wide+5
    branch_pc=wide+(17 if site=="root_a" else 23)
    # B needs a six-byte near JGE. A/C use the two-byte short form.
    hot=wide+{"root_a":28,"root_b":38,"root_c":34}[site]
    row=details[site]
    retry=row["signed_retry"]
    private=retry+8
    rounded=row["positions"]["rounded"]
    old=roots.Run(raw,site)
    control=(shared.Probe(previous,site,row) if prior_retry else roots.Run(previous,site,iteration_pc=old_div))
    new=shared.Probe(image,site,row)
    before,after,steps,outer=[],[],[],set()
    control.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,_: before.append(pc-blocks.B))
    def record(vm,pc,size,_):
        addr=pc-blocks.B
        after.append(addr)
        if addr in (old_div,private,branch_pc,retry+20,rounded):
            steps.append((addr,*(vm.reg_read(blocks.REG[k]) for k in ("rsi","rax","rdx","r10","eflags"))))
            outer.add((vm.reg_read(blocks.REG["rbx"]),vm.reg_read(blocks.REG["r11"])))
    new.vm.hook_add(uc.UC_HOOK_CODE,record)
    classes=Counter()
    def one(n,start=None):
        forced=start is not None
        state=blocks.registers(Random(bench.SEED+n)) | {reg:n}
        rbx=roots.ROOT_LIMIT if site=="root_a" else state["rbx"]
        r11=blocks.B+0x3af7618 if site=="root_c" else state["r11"]
        old.entry,control.entry,new.entry=(wide,hot,retry) if forced else (base,base,base)
        if forced:
            state.update(rsi=start,rdx=start,rbx=rbx,r11=r11)
            if site!="root_a":
                state["r10"]=roots.ROOT_LIMIT
        before.clear()
        after.clear()
        steps.clear()
        outer.clear()
        result=old.run(state)
        require(result==control.run(state)==new.run(state) and
                old.faults==control.faults==new.faults,"different result or #DE",n,start)
        require(outer=={(rbx,r11)},"changed RBX or table register",site,n,start)
        m=roots.WORD-n
        y=start if forced else n>>1
        index=number=aliases=0
        first_sum=first_next=trap=None
        while index<len(steps):
            pc,divisor,a,d,r10,flags=steps[index]
            use_alias=y>0 and (forced or number>0)
            require(pc==(private if use_alias else old_div) and
                    (divisor,a,d)==(y & roots.MASK,n,roots.MASK),"signed operands",n,number)
            high=state["r10"] if site=="root_a" else roots.ROOT_LIMIT
            require(r10==(state["r10"] if not number else high),"R10",n)
            if y<=0:
                bits=n|divisor
                expected=((bits>>31)&1)|(int(((bits>>32)&255).bit_count()%2==0)<<2)
                require(flags&0xc5==expected and pc==old_div,"fault status")
            number+=1
            aliases+=int(use_alias)
            index+=1
            if y==0 or (y==-1 and m==roots.SIGN):
                require(new.faults==[0] and index==len(steps) and pc==old_div,"wrong first fault")
                trap="zero" if y==0 else "overflow"
                break
            quotient=-(m//y) if y>0 else m//(-y)
            s=y+quotient
            h=s//2
            z=h if s>=0 else -((-s)//2)
            require(-roots.SIGN<=s<roots.SIGN,"signed wrap")
            if number==1:
                first_sum,first_next=s,z
            cmp_pc,divisor,a,d,r10,flags=steps[index]
            status=(s&1)|(int(h==0)<<6)|(int(h<0)<<7)
            require(cmp_pc==(retry+20 if use_alias else branch_pc) and
                    (divisor,a,d,r10)==(y & roots.MASK,s & roots.MASK,h & roots.MASK,high)
                    and flags&0x8c1==status,"SAR status",n,number)
            index+=1
            if h<=0:
                compare,divisor,a,d,_,_=steps[index]
                require(compare==rounded and divisor==y&roots.MASK and d==z&roots.MASK,
                        "nonpositive rounding",n,number)
                index+=1
            label=("positive" if s>=2 else "one" if s==1 else "zero" if s==0
                   else "negative odd" if s&1 else "negative even")
            if use_alias:
                classes[label]+=1
                require(z<y,"non-descending positive divisor")
            if z>=y:
                require(index==len(steps) and not new.faults and y<0,"late signed retry",n)
                break
            y=z
        require(number==new.iterations and bool(trap)==bool(new.faults),"count or terminal")
        if not forced:
            savings=-entry_change if prior_retry else (
                3*(number-3)-1 if site=="root_a" else 4*(number-3))
            require(number>=4 and aliases==number-2 and number==control.iterations and
                    len(before)-len(after)==savings,"signed savings",n,number)
        return dict(first_sum=first_sum,first_next=first_next,trap=trap,divisions=number,
                    private=aliases,previous=len(before),current=len(after))
    probes=values()
    recorded={n:one(n) for n in probes}
    forced=[dict(n=n,y=y,**one(n&roots.MASK,y)) for n,y in FORCED]
    require({c["trap"] for c in forced}=={None,"zero","overflow"} and
            set(classes)=={"positive","one","zero","negative odd","negative even"},"branch coverage")
    sample=(roots.SIGN,roots.SIGN+3,roots.SIGN+1000,roots.WORD-1001,roots.MASK)
    return dict(inputs=len(recorded),faults=sum(v["trap"] is not None for v in recorded.values()),
                cases={str(k):recorded[k] for k in sample},forced=forced,classes=dict(classes))


def controls(image,details,*,site=SITE):
    """Mutate only the added code. Stop before consuming a wrong divisor."""
    records={}
    reg,_,_,wide,_,end=LOOPS[site]
    retry=details[site]["signed_retry"]
    private=retry+8
    rounded=details[site]["positions"]["rounded"]
    for label,n,y,pc,replacement,wrong,desired in (
            ("JG ignores sign",-8,2,retry+20,b"\x75",private,roots.MASK),
            ("logical half",-roots.SIGN,1,retry+19,b"\xea",retry+20,1<<62),
            ("skip carry",-6,2,retry+23,pack("<i",rounded-retry-LENGTH),wide+5,roots.MASK),
            ("narrow divisor",-1,1<<40,retry,b"\x90",private,0)):
        guest=shared.Probe(image,site,details[site])
        guest.iterations,guest.data,guest.faults=0,[],[]
        vm=guest.vm
        vm.mem_write(blocks.B+pc,replacement)
        visits=[]
        def stop(vm,at,size,_):
            if label=="logical half" and at-blocks.B==retry+20:
                # SHR also changes OF. Observe the first wrong half
                # before JG sees that flag and can take a different edge.
                visits.append((at-blocks.B,vm.reg_read(blocks.REG["rdx"])))
                vm.emu_stop()
                return
            if at-blocks.B in (private,wide+5):
                visits.append((at-blocks.B,vm.reg_read(blocks.REG["rsi"])))
                if len(visits)==(1 if label=="narrow divisor" else 2):
                    vm.emu_stop()
        vm.ctl_set_exits([blocks.B+end])
        vm.hook_add(uc.UC_HOOK_CODE,stop)
        for k,v in {reg:n&roots.MASK,"rdx":y,"r10":roots.ROOT_LIMIT}.items():
            vm.reg_write(blocks.REG[k],v)
        vm.emu_start(blocks.B+retry,0,count=48)
        require(not guest.data and not guest.faults and visits and visits[-1]==(wrong,desired),
                "unobserved mutant",label,visits)
        records[label]=dict(location=hex(pc),n=n,y=y,observed=desired,destination=hex(wrong))
    return records


def native_cuts(folder,sources,details,*,identity=candidate.EXPECTED,site=SITE):
    """Exercise both #DE cases through the stock native signal handler.

    These are interior states. Each entry stub executes the indicated site
    with one positive divisor, without changing any game instruction.
    """
    divisors=(3037000498,3037000499,3037000500)
    wide=LOOPS[site][3]
    rbx=roots.ROOT_LIMIT if site=="root_a" else 11
    r10=15 if site=="root_a" else roots.ROOT_LIMIT
    r11=0x3af7618 if site=="root_c" else 16
    rdi=0x87654321 if site=="root_c" else roots.SIGN
    rcx=0x12345678 if site=="root_a" else roots.SIGN
    output={}
    for name,path in sources.items():
        image=path.read_bytes()
        expected=ORIGINAL if name=="stock" else identity
        require(build.digest(image)==expected,"forced image")
        appended={} if name=="stock" else piecewise_native.extra(image,name,details)
        entry=wide if name=="stock" else details[site]["signed_retry"]
        text=[".text",".global recover"]
        for wrapper,y in zip(LOOPS,divisors,strict=True):
            text.extend([".global "+wrapper,wrapper+":","push %rbp","push %rbx","push %r12","push %r13",
                         "push %r14","push %r15","mov %rsp,expected_rsp(%rip)","push %rsi","popfq",
                         "mov %rdi,%rcx","mov $"+str(rbx)+",%ebx","mov $12,%ebp","mov $13,%r8d","mov $14,%r9d",
                         "mov $"+str(r10)+",%r10d","mov $"+str(r11)+",%r11d","mov $17,%r12d","mov $18,%r13d",
                         "mov $19,%r14d","mov $20,%r15d","mov $"+str(y)+",%esi","mov %rsi,%rdx",
                         ])
            if site=="root_a":
                text.append("mov $0x12345678,%ecx")
            if site=="root_c":
                text.append("mov $0x87654321,%edi")
            text.append(f"jmp {entry:#x}")
        text.extend(["recover:","pop %r15","pop %r14","pop %r13","pop %r12","pop %rbx","pop %rbp",
                     "ret",'.section .coords,"ax",@progbits'])
        for _,a,b,*_ in sorted(inplace.ROOTS.values(),key=lambda t:t[1]):
            text.extend([f".org {a-0x1c2b000},0xcc",f'.incbin "{path}",{a},{b-a}'])
        flags=[]
        if appended:
            origin=piecewise_native.seed_base(appended)
            flags.append(f"-Wl,--section-start=.seed={origin:#x}")
            text.append('.section .seed,"ax",@progbits')
            for address,size in sorted(appended.items()):
                text.extend([f".org {address-origin},0xcc",f'.incbin "{path}",{address},{size}'])
        text.append('.section .note.GNU-stack,"",@progbits')
        assembly=folder/(name+".S")
        binary=folder/name
        assembly.write_text("\n".join(text)+"\n")
        driver=Path(__file__).resolve().with_name("tangent_roots_native.c")
        subprocess.run(["gcc","-Wall","-Wextra","-Werror","-O2","-no-pie","-Wl,--build-id=none",
                        "-Wl,--section-start=.coords=0x1c2b000",*flags,driver,assembly,"-o",binary],
                       check=True,cwd=folder)
        piecewise_native.check_regions(image,binary.read_bytes(),appended,signals=True)
        blob=subprocess.check_output([binary],input=bench.packed([roots.SIGN]),timeout=10)
        records=list(iter_unpack("<22Q",blob))
        require(len(records)==6,"forced count")
        for index,row in enumerate(records):
            divisor=roots.MASK if index<2 else 0
            require(row[:16]==(roots.SIGN,rbx,rcx,roots.MASK,divisor,rdi,12,13,14,
                    r10,r11,17,18,19,20,wide+5) and row[17:19]==(0,0) and row[20]==wide+5,
                    "native zero or overflow",name,index,row)
        output[name]=blob
    require(output["stock"]==output["retry"],"native cut mismatch")
    return dict(divisors=list(divisors),overflow=2,zero=4,pc=hex(wide+5),
                sha256=build.digest(output["stock"]))


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Rb digest")
    shape=layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details=shape["roots"]
    require([details[k]["size"] for k in LOOPS]==[305,320,347] and shape["size"]==987,"Rb layout")
    with TemporaryDirectory() as tmp:
        previous,_=baseline.build_from_stock(raw,Path(tmp)/"q")
    require(build.digest(previous)==baseline.EXPECTED,"Q digest")
    probes=shared.samples() | parent.EXTRAS | set(range(32))
    if full:
        norm,history=bench.history(raw)
        rows=trial.datasets(norm)
        probes.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts=shared.compare(raw,image,details,sorted(probes),arithmetic=Arithmetic,guarded=True)
    result=dict(original=ORIGINAL,parent=baseline.EXPECTED,candidate=candidate.EXPECTED,layout=shape,
                dispatch=both.observe(image,details,changed=("root_c",)),
                entry=parent.observe(raw,image,details,arithmetic=Arithmetic),
                mutations=parent.controls(image,details),boundaries=q.boundaries(image,details),
                projection=projection(raw,previous,image,details),proof=Arithmetic.proof(),
                registers=split_paths.verify(raw,image,details,guarded=True,full_inputs=parent.WHOLE,
                                             exact_small=True),
                vectors=vectors,signed=prior.check_signed(raw,image,details,profile=Profile,
                                                           sites=("root_a","root_c")),
                retry=inspect_signed(raw,previous,image,details),damage=controls(image,details),
                controls=prior.controls(raw,image,details,profile=Profile),
                traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def check_directory(source,folder,*,verifier=verify,identity=candidate.EXPECTED):
    result=both.check_directory(source,folder,verifier=verifier)
    with TemporaryDirectory(dir=folder) as tmp:
        sources=dict(stock=source.resolve(),retry=(folder/"stellaris").resolve())
        result["forced_native"]=native_cuts(Path(tmp).resolve(),sources,result["layout"]["roots"],
                                           identity=identity)
    return result


def checked_build(source,folder,*,assembler=candidate,verifier=verify):
    assembler.build_from_stock(source.read_bytes(),folder)
    result=check_directory(source,folder,verifier=verifier,identity=assembler.EXPECTED)
    data=(json.dumps(result,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(data)
    return result,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result=check_directory(args.original,root)
        report=(root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report=checked_build(args.original,root)
    print("Rb",result["candidate"],build.digest(report))
