"""Paired length dispatch. Compare faults only after a stated PC mapping."""
from dataclasses import dataclass
from collections import Counter
from io import BytesIO
from random import Random
from struct import pack
import subprocess

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from patcher import build,unwind
from . import economy_dual as d,economy_dual_zero as z,economy_dual_parity as parity
from . import blocks,scan_interference,serial_vectors,economy_dual_cases as cases
from . import economy_dual_zero_check as checks
from .register_machine import Arena,compare,conjunction as both,disjunction as either,inv,word,smt,extend
from .page_scan_paths import eq,less,mask
from .root_flow import require


SOURCE=build.PATCHES/"economy_dual_map.S"
LIMITS={"M":31,"L":127}
PREF={"econ_category":0xde0a87,"econ_resource":0xde1acc}


@dataclass(frozen=True)
class Mapped(d.Patch):
    rows:int
    first:int

    def key_pc(self,n):
        return self.first if n>self.rows else self.head+2*(self.name=="econ_category")


def script():
    sections=[(0xde0aac,"join_econ_category")]
    entries=[]
    for name,(_,h,_,hit,miss) in d.SITES.items():
        sections.extend([(PREF[name],"prefix_"+name),(d.AT[name],"helper_"+name)])
        entries.extend([f"hit_{name} = {hit:#x};",f"miss_{name} = {miss:#x};"])
    return "\n".join([*entries,"SECTIONS {",
                      *(f".{s} {a:#x} : {{ *(.{s}) }}" for a,s in sorted(sections)),
                      f".eh_frame {unwind.META:#x} : {{ KEEP(*(.eh_frame)) }}",
                      "/DISCARD/ : { *(.note.GNU-stack) *(.comment) }","}"])+"\n"


def retarget(part):
    """Both full-width page resumes now go to the same mapped load."""
    active=part.start+6
    data=bytearray(part.body[6:-14])
    read=active+len(data)+8
    changed=[]
    for op in d.decode(bytes(data),active):
        if not op.mnemonic.startswith("j") or op.operands[0].imm!=part.head:
            continue
        require(op.mnemonic=="jne" and op.imm_size==4,"unknown resumption")
        idx=op.address-active+op.imm_offset
        data[idx:idx+4]=pack("i",read-op.address-op.size)
        changed.append(op.address)
    require(len(changed)==2,"expected ordinary and alternate page resumes")
    return bytes(data),read


def assemble(folder,raw,base,key):
    folder.mkdir(mode=0o700)
    states=unwind.directives(ELFFile(BytesIO(raw)),d.SITES,folder/"frames.inc")
    for fn,piece in zip(("c.bin","r.bin"),base.values(),strict=True):
        (folder/fn).write_bytes(retarget(piece)[0])
    (folder/"layout.ld").write_text(script())
    subprocess.run(["gcc","-c","-I.",f"-DLIMIT_ROWS={LIMITS[key]}",SOURCE,"-o","m.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-T","layout.ld","m.o","-o","m.elf"],cwd=folder,check=True)
    elf=ELFFile(BytesIO((folder/"m.elf").read_bytes()))
    _,info=unwind._info(elf)
    frames={f["initial_location"]:f for f in info.get_entries() if isinstance(f,FDE)}
    require(set(frames)==set(d.AT.values()),"frame coverage")
    def section(kind,name,pc):
        part=elf.get_section_by_name(f".{kind}_{name}")
        require(part["sh_addr"]==pc and part["sh_flags"]==6,"code permissions")
        return part.data()
    out={}
    last=0x3829680+1205
    for name,prior in base.items():
        h=prior.head
        prefix=section("prefix",name,PREF[name])
        changes={PREF[name]:prefix}
        if name=="econ_category":
            changes[0xde0aac]=section("join",name,0xde0aac)
            require(len(changes[0xde0aac])==7 and PREF[name]+len(prefix)==h+16,"category size")
        else:
            require(PREF[name]+len(prefix)==h,"resource size",len(prefix))
        body=section("helper",name,prior.start)
        linked,first=retarget(prior)
        require(body[6:first-prior.start-8]==linked and first==prior.stop-14+8,"wrong page tail")
        item=Mapped(name,prior.width,first-8,changes,body,LIMITS[key],first)
        require(last<=item.start<item.stop<=build.LIMIT and frames[item.start]["address_range"]==len(body)
                and all(unwind._state(frames[item.start],pc)==states[name] for pc in range(item.start,item.stop)),
                "helper CFI or space",name)
        out[name]=item
        last=item.stop
    return out


def arithmetic(limit):
    n,q="rcx","rdx"
    e=f"(bvshl {n} {word(2)})"
    p=f"(bvadd {q} {word(4)})"
    lo=lambda x:smt.extract(x,32)
    domain=both(less(word(0),n),less(n,word(1<<31)))
    short=both(domain,inv(less(word(limit),n)))
    reachable=both(less(q,e),eq(mask(q,3),word(0)))
    old,small=compare(e,p),compare(lo(e),lo(p),32)
    with Arena() as a:
        a.check("unsigned_dispatch",both(domain,inv(eq(less(word(limit),n),
                                                      less(word(limit,32),lo(n))))))
        a.check("no_truncation",both(short,reachable,either(inv(eq(e,extend(lo(e),32))),
                                                      inv(eq(p,extend(lo(p),32))))))
        a.check("all_cmp_flags",both(short,reachable,either(*(inv(eq(old[f],small[f])) for f in old))))
        a.check("advance",both(domain,reachable,either(inv(less(q,p)),less(e,p))))
        a.check("wide_counterexample",both(eq(n,word(0x40000001)),eq(q,word(0)),
                                           eq(lo(e),lo(p)),inv(eq(e,p))),"sat")
        return a.answers


def front(raw,p,base):
    name,h=p.name,p.head
    a=PREF[name]
    hit,miss=d.SITES[name][3:]
    cur=d.CUR[name]
    reg="e"+cur[1:]
    cat=name=="econ_category"
    prefix=z.instructions(d.decode(p.changes[a],a))
    gate=0xde0aae if cat else p.relay
    require(prefix[:2]==[("cmp",f"ecx, {p.rows:#x}"),("ja",hex(gate))],"dispatch")
    stock=d.decode(raw[a:h+16],a)
    split=next(j for j,i in enumerate(stock) if i.address==h)
    start=z.instructions(stock[:3])
    require(start==[("shl","rcx, 2"),("xor","eax, eax"),("xor",reg+", "+reg)] and
            all(i.mnemonic=="nop" for i in stock[3:split]),"old initializer")
    read=("cmp",f"dword ptr [rsi + {cur}], ebp")
    tail=[read,("je",hex(hit)),("add",cur+", 4"),("cmp","rcx, "+cur),
          ("jne",hex(h)),("jmp",hex(miss))]
    require(z.instructions(stock[split:])==tail,"stock loop")
    if cat:
        short=[read,("je",hex(hit)),("add","edx, 4"),("cmp","ecx, edx"),
               ("jne",hex(h+2)),("jmp",hex(miss))]
        require(d.decode(p.changes[a],a)[5].address==p.key_pc(1) and
                prefix[2:]==[("shl","ecx, 2"),("xor","eax, eax"),("cdq","")]+short and
                z.instructions(d.decode(p.changes[0xde0aac],0xde0aac))==
                [("jmp","0xde0af9"),("jmp",hex(p.relay))] and
                z.instructions(d.decode(raw[0xde0aac:0xde0ab3],0xde0aac))==
                [("jne","0xde0aff"),("jmp","0xde0da2")] and
                z.instructions(d.decode(raw[0xde0af9:0xde0aff],0xde0af9))==[("je","0xde0da2")],
                "small category or shared completion")
    else:
        require(prefix[2:5]==start and len(prefix)==6 and prefix[-1][0]=="nop","small resource")
    large=d.decode(p.body[p.relay-p.start:],p.relay)
    require(z.instructions(large)==start+tail[:4]+[("jne",hex(p.start+6)),("jmp",hex(miss))]
            and large[3].address==p.first,"mapped loop")
    old=d.decode(base.body[6:-14],base.start+6)
    current=d.decode(p.body[6:p.relay-p.start],p.start+6)
    redirects=[]
    for x,y in zip(old,current,strict=True):
        require(x.address==y.address and x.size==y.size,"different body positions")
        if x.bytes!=y.bytes:
            require((x.mnemonic,x.op_str,y.mnemonic,y.op_str)==("jne",hex(h),"jne",hex(p.first)),
                    "other body edit")
            redirects.append(hex(x.address))
    require(len(redirects)==2 and (current[0].mnemonic,current[0].op_str)==("test","rax, rax"),
            "page resumption")
    return dict(cutoff=p.rows,first=[hex(p.key_pc(1)),hex(p.first)],old=hex(h),resumes=redirects,
                prior_body=build.digest(base.body))


def reject_width(raw,parts):
    """A wrong 32-bit long setup changes RCX before the first key can fault."""
    out={}
    for name,p in parts.items():
        original,mutant=cases.machine(raw),cases.machine(raw,parts)
        # Replace REX.W (0x48) with a redundant 32-bit REX. Same length,
        # same key PC, and even the same eventual first index on success.
        require(p.body[p.relay-p.start]==0x48,"missing 64-bit shift")
        mutant.uc.mem_write(blocks.B+p.relay,b"\x40")
        regs=blocks.registers(Random(9281))
        regs.update(rcx=0x40000001,rsi=blocks.END)
        observed=[]
        for g,pc in ((original,p.head),(mutant,p.first)):
            g.configure(name)
            g.enter=blocks.B+PREF[name]
            stop,events,_=serial_vectors.run(g,regs,blocks.HEAP,b"")
            state={k:g.uc.reg_read(r) for k,r in blocks.REG.items()}
            require(stop is None and state.pop("rip")==blocks.B+pc,"first key did not fault")
            observed.append((events,state))
        (a,old),(b,bad)=observed
        require(a==b and [k for k in old if old[k]!=bad[k]]==["rcx"] and
                old["rcx"]==0x100000004 and bad["rcx"]==4,"undetected width mutation")
        out[name]=dict(count=regs["rcx"],rcx=[old["rcx"],bad["rcx"]])
    return out


def vectors(raw,parts,name):
    """Use only producer states. Check raw sigcontext and the declared PC pair."""
    p=parts[name]
    hit,miss=d.SITES[name][3:]
    old,new=cases.machine(raw),cases.machine(raw,parts)
    key,match,other=cases.cases.values(cases.countdown.original(raw,name)[1])
    counts=Counter()
    for g in (old,new):
        g.configure(name)
        g.enter=blocks.B+PREF[name]
    def trial(start,data,n,j,kind,fault=False):
        regs=blocks.registers(Random(start+n))
        regs.update(rcx=n,rbp=key,rsi=start,eflags=0xad7)
        records=[]
        for g in (old,new):
            stop,events,_=serial_vectors.run(g,regs,start,data)
            registers={k:g.uc.reg_read(r) for k,r in blocks.REG.items()}
            if fault:
                expected=p.head if g is old else p.key_pc(n)
                require(stop is None and registers.pop("rip")==blocks.B+expected,"wrong fault map",name,n)
            else:
                require(stop==(miss if j<0 else hit),"wrong result",name,n,j)
            records.append((stop,events,registers))
        require(records[0]==records[1],"changed state",name,start,n,j,kind)
        counts[kind]+=1
    for n in (*range(1,35),63,64,65,108,126,127,128,129,211,212,213,337,1025):
        for j in sorted({-1,0,1,2,n//2,n-2,n-1}):
            if not -1<=j<n:
                continue
            values=[other]*n
            if j>=0:
                values[j]=values[-1]=match
            for pos in (blocks.HEAP+8192,blocks.HEAP+4093,blocks.END-4*n):
                trial(pos,b"".join(values),n,j,"ordinary")
        for avail in sorted({0,1,n//2,n-1}):
            for tail in range(4):
                start=blocks.END-4*avail-tail
                data=other*avail+other[:tail]
                for bound in sorted({max(n,avail+1),0x40000001,0x7fffffff}):
                    trial(start,data,bound,-1,"fault",True)
                    if avail:
                        trial(start,other*(avail-1)+match+other[:tail],bound,avail-1,"late_hit")
    ptr=blocks.HEAP+0x80
    for g in (old,new):
        g.enter=blocks.B+d.BRANCH[name]-5
        g.exits.append(blocks.B+p.head+25)
        g.uc.ctl_set_exits(g.exits)
    for n in (0,0xffffffff,0x80000000,1,2,15,31,32,33,64,108,127,128,211,337,0x7fffffff):
        for final in (False,True):
            amount=min(n,337)
            start=blocks.END-4*amount
            data=other*amount if not final or not amount else other*(amount-1)+match
            state=blocks.registers(Random(n))
            state.update(rbp=key,**{("rbx" if name=="econ_category" else "rdx"):ptr})
            seen=[]
            for g in (old,new):
                g.uc.mem_write(ptr+16,pack("<QII",start,0,n))
                stop,events,_=serial_vectors.run(g,state,start,data)
                regs={k:g.uc.reg_read(r) for k,r in blocks.REG.items()}
                if stop is None:
                    require(n==0x7fffffff and not final and
                            regs.pop("rip")==blocks.B+(p.head if g is old else p.key_pc(n)),
                            "unexpected entry fault")
                seen.append((stop,events,regs))
            require(seen[0]==seen[1],"entry route",name,n,final)
            counts["producer"]+=1
    for n in (4,31,32,33,108,127,128,129,211,337):
        for j in sorted({i for i in (*range(1,min(n-1,35)),n//2,n-2,*range(47,n,16)) if 0<i<n-1}):
            address=blocks.HEAP+256+4*(j%2)
            values=other*(j+1)+match+other*(n-j-2)
            regs=blocks.registers(Random(9281))
            regs.update(rcx=n,rsi=address,rbp=key)
            for cut,pos in ((j-1,j),(j,n),(j+1,j+1)):
                expected=[]
                for g in (old,new):
                    target=(0,PREF[name],0,hit,miss)
                    stop,live,image=scan_interference.observe(g,target,regs,address,values,
                                                              cut*4,match+other,destination=j*4)
                    require(stop==(hit if pos<n else miss) and live[d.CUR[name]]==4*pos and
                            len(g.trace)==min(pos+1,n),"publication")
                    expected.append((image,g.trace.copy(),[g.uc.reg_read(r) for r in blocks.REG.values()]))
                require(expected[0]==expected[1],"different publication trace")
                counts["publication"]+=1
    return dict(totals=counts)


def verify(folder,raw,reference,variants):
    from . import economy_dual_map_native as native
    result=dict(original=build.digest(raw),upstream=parity.upstream(raw),proof=build.digest(z.PRIOR.read_bytes()),
                entries={},signals={},amounts={})
    for key,parts in variants.items():
        row=result["entries"][key]=dict(layout=d.manifest(parts),checks={},empty=parity.empty(raw,parts),
                                         controls=reject_width(raw,parts),
                                         arithmetic=arithmetic(LIMITS[key]))
        for name,p in parts.items():
            item=row["checks"][name]=dict(front=front(raw,p,reference[name]),scans=vectors(raw,parts,name))
            print(key,name,len(p.body),dict(item["scans"]["totals"]),flush=True)
    for key,parts in ({"O":{}}|variants).items():
        data,result["signals"][key]=native.probes(folder/f"signals-{key}",raw,parts)
        amount,result["amounts"][key]=checks.probes(folder/f"amounts-{key}",raw,parts,None)
        if key=="O":
            expected=data,amount
        require((data,amount)==expected,"different mapped fault or exact amount record",key)
    return result
