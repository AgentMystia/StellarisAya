"""Keep both empty paths byte-identical. Share the verified page scans at their original RVAs."""
from dataclasses import dataclass,replace
from io import BytesIO
import json
from pathlib import Path
from random import Random
import subprocess

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from patcher import build, unwind
from . import blocks,economy_dual as d,economy_dual_cases as cases,serial_vectors
from .register_machine import (Arena, State, code_at, compare, conjunction, inv, mismatches,
                               sign, summary, walk, word)
from .root_flow import require, take


SOURCE = build.PATCHES/"economy_dual_zero.S"
PRIOR = SOURCE.parents[1]/"evidence/economy-dual.json"
HISTORY = SOURCE.parents[1]/"benchmarks/economy-dual.json"
NEGATIVE = dict(econ_category=0xde0dc4, econ_resource=0xde1e10)
VARIANTS = ("Z","P")
PICK = dict(econ_category="B8",econ_resource="B16")
ZERO = word(0)


@dataclass(frozen=True)
class Variant(d.Patch):
    padded: bool
    cold: int
    active: int

    @property
    def gate(self):
        return self.head-12 if self.padded else d.SITES[self.name][-1]-25

    def code(self, raw):
        return (d.decode(raw[self.head:self.head+9]+self.changes[self.head+9],self.head)+
                d.decode(self.body,self.start))


def baseline(folder,raw):
    require(build.digest(HISTORY.read_bytes())=="5500fcff9253a59a85215c17e44778b16903b1c6e9fb4ac0d965a5d7a676fd8a" and
            build.digest(PRIOR.read_bytes())==json.loads(HISTORY.read_bytes())["plan"]["proof"],
            "changed B experiments")
    proofs=json.loads(PRIOR.read_bytes())
    selected={}
    for name,key in PICK.items():
        parts=d.assemble(folder/key,raw,key)
        old=proofs["programs"][key]
        require(d.manifest(parts)==old["pieces"],"different page code",name)
        require(all(a["status"]=="unsat" for a in old["entries"][name]["proof"]["status"].values()),
                "missing page proof")
        selected[name]=parts[name]
    return selected


def place(name,kind):
    head, miss=d.SITES[name][1],d.SITES[name][-1]
    pad = name=="econ_resource" and kind=="P"
    return (head-12 if pad else miss-25), pad


def script(kind):
    rows,sections=[],[]
    for name,(_,head,_,_,miss) in d.SITES.items():
        gate,_=place(name,kind)
        rows.extend([f"{name}_negative = {NEGATIVE[name]:#x};",f"{name}_miss = {miss:#x};"])
        for label,addr in (("ztail",head+9),("zgate",gate),("zbody",d.AT[name])):
            sections.append((addr,f".{label}_{name} {addr:#x} : {{ *(.{label}_{name}) }}"))
    return "\n".join([*rows,"SECTIONS {",*(item for _,item in sorted(sections)),
                      f".eh_frame {unwind.META:#x} : {{ KEEP(*(.eh_frame)) }}",
                      "/DISCARD/ : { *(.note.GNU-stack) *(.comment) }","}"])+"\n"


def assemble(folder,raw,base,kind):
    require(kind in VARIANTS,"unknown layout")
    folder.mkdir(mode=0o700)
    original=ELFFile(BytesIO(raw))
    states=unwind.directives(original,d.SITES,folder/"frames.inc")
    for filename,p in zip(("c.bin","r.bin"),base.values(),strict=True):
        branch,*_=d.decode(p.body,p.start)
        require(branch.mnemonic=="jae" and branch.size==6 and branch.operands[0].imm==p.stop-14,
                "different inactive prefix")
        (folder/filename).write_bytes(p.body[6:-14])
    (folder/"layout.ld").write_text(script(kind))
    flags=["-DPAD_RESOURCE"] if kind=="P" else []
    subprocess.run(["gcc","-c","-I.",*flags,SOURCE,"-o","z.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-T","layout.ld","z.o","-o","z.elf"],cwd=folder,check=True)
    elf=ELFFile(BytesIO((folder/"z.elf").read_bytes()))
    _,info=unwind._info(elf)
    bodies={f["initial_location"]:f for f in info.get_entries() if isinstance(f,FDE)}
    require(set(bodies)==set(d.AT.values()),"helper count")
    def sym(key):
        item,=elf.get_section_by_name(".symtab").get_symbol_by_name(key)
        return item["st_value"]
    result={}
    last=0x3829680+1205
    for name,(_,head,*_) in d.SITES.items():
        prior=base[name]
        gate,padded=place(name,kind)
        def read(label,address):
            seg=elf.get_section_by_name("."+label+"_"+name)
            require(seg["sh_addr"]==address and seg["sh_flags"]==6, "linked VMA or mapping")
            return seg.data()
        body=read("zbody",prior.start)
        tail=read("ztail",head+9)
        hook=read("zgate",gate)
        active=sym("active_"+name)
        cold=prior.stop-14
        require(len(tail)==7 and len(hook)==(12 if padded else 25) and active==prior.start+6 and
                body[6:cold-prior.start]==prior.body[6:-14] and
                (len(body)==cold-prior.start if padded else sym("cold_"+name)==cold),
                "different verified page body",name)
        item=Variant(name,prior.width,sym("dispatch_"+name),{head+9:tail,gate:hook},body,padded,cold,active)
        require(last<=item.start<item.stop<=build.LIMIT and
                all(unwind._state(bodies[item.start],pc)==states[name] for pc in range(item.start,item.stop)),
                "CFI or RX overlap")
        require(bodies[item.start]["address_range"]==len(body),"incomplete FDE")
        last=item.stop
        result[name]=item
    return result


def instructions(seq):
    return [(i.mnemonic,i.op_str) for i in seq]


def front(raw,p,prior):
    """Reuse the B transition proof only after comparing both actual paths."""
    head=p.head
    miss=d.SITES[p.name][-1]
    old=d.decode(prior.changes[head+9],head+9)
    new=d.decode(p.changes[head+9],head+9)
    require(instructions(old[:2])==instructions(new[:2]) and new[2].mnemonic=="jmp" and
            new[2].operands[0].imm==p.relay and all(i.mnemonic=="nop" for i in new[3:]),
            "conditional low-byte edge")
    gate=d.decode(p.changes[p.gate],p.gate)
    seq=[i for i in gate if i.address>=p.relay]
    require(instructions(seq[:2])==instructions(old[2:4]) and
            instructions(seq[:3])==[("cmp","rcx, "+d.CUR[p.name]),("je",hex(miss)),("jmp",hex(p.active))]
            and all(i.mnemonic=="nop" for i in seq[3:]),"different full comparison")
    require(instructions(d.decode(p.body[6:p.cold-p.start],p.active)[:1])==[("test","rax, rax")],
            "unconsumed carry")
    trial=p.projection(raw,d.BRANCH[p.name]-2,miss+10)
    origin=d.BRANCH[p.name]-2
    for a,b in ((origin,d.BRANCH[p.name]+2),(head,head+9),(head+16,head+35),(miss,miss+10)):
        require(trial[a-origin:b-origin]==raw[a:b], "changed empty path",hex(a))
    if p.padded:
        require(all(i.mnemonic=="nop" for i in d.decode(raw[p.gate:head],p.gate)) and
                instructions(gate[:1])==[("jmp",hex(head))] and p.relay==p.gate+2,
                "positive preamble")
    else:
        require(instructions(gate[:3])==[("cmp","rax, 0x186a1"),("jae",hex(p.cold)),("jmp",hex(miss))]
                and p.relay==p.gate+14,"amount dispatch")
    return dict(unchanged_empty=[hex(head+16),hex(head+35)], reused_body=build.digest(prior.body[6:-14]),
                observed_first=hex(head), amount_load=hex(miss+7))


class Amount(State):
    def copy(self):
        return Amount(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="js":
            return self.flags["sf"]
        if op=="jae":
            return inv(self.flags["cf"])
        return super().condition(op)


def arithmetic(raw,p,*,negative=False):
    if p.padded:
        return {}
    miss=d.SITES[p.name][-1]
    cold=NEGATIVE[p.name]
    require(take(d.DIS,raw,p.gate,"test rax, rax",f"js {cold:#x}","mov ecx, 0x186a0",
                 "cmp rax, 0x186a1",f"jb {miss:#x}","mov rax, rcx")==miss and
            take(d.DIS,raw,miss,f"lea rcx, [rip + {d.ZERO-miss-7:#x}]")==miss+7,
            "unknown comparison and clamp")
    old=code_at(raw,(p.gate,miss+7))
    changed=code_at(raw,(miss,miss+7))
    for i in d.decode(p.changes[p.gate],p.gate)+d.decode(p.body[p.cold-p.start:],p.cold):
        changed[i.address]=i
    require(changed[p.cold].mnemonic==old[p.gate].mnemonic=="test" and
            changed[p.cold].op_str==old[p.gate].op_str=="rax, rax","different undefined AF source")
    with Arena() as a:
        initial=State.entry()
        signed=sign("rax")
        flags=compare("rax",ZERO)
        del flags["af"]
        desired=Amount(initial.gpr,flags)
        amount=f"(ite (bvult rax {word(100001)}) rax {word(100000)})"
        zero=f"(bvadd base {word(d.ZERO)})"
        other=Amount(initial.gpr|dict(rax=amount,rcx=zero),compare("rax",word(100001)))
        targets={cold:(signed,desired),miss+7:(inv(signed),other)}
        stats={}
        for key,body in (("original",old),("candidate",changed)):
            paths=walk(a,body,p.gate,set(targets),Amount(initial.gpr,initial.flags))
            a.check(key,mismatches(paths,targets),"sat" if negative and key=="candidate" else "unsat")
            stats[key]=summary(paths)
        return dict(proof=a.answers,paths=stats)


def amount_cases(raw,parts,name):
    p=parts[name]
    miss=d.SITES[name][-1]
    old=cases.machine(raw)
    new=cases.machine(raw,parts)
    def run(cpu,x,flags):
        cpu.enter=blocks.B+miss-25
        cpu.exits=[blocks.B+NEGATIVE[name],blocks.B+miss+7]
        cpu.uc.ctl_set_exits(cpu.exits)
        state=blocks.registers(Random(27144646+abs(x)))
        state.update(rax=x&cases.MASK,eflags=flags)
        stop,trace,observed=serial_vectors.run(cpu,state,blocks.HEAP,b"")
        require(not trace and stop in (NEGATIVE[name],miss+7), "added data event or wrong exit")
        return observed
    totals=0
    for x in (-(1<<63),-100001,-1,0,1,99999,100000,100001,100002,(1<<32)+1,(1<<63)-1):
        for flags in (0x202,0xad7):
            a,b=[run(g,x,flags) for g in (old,new)]
            require(a==b,"amount state",name,x)
            totals+=1
    if p.padded:
        return dict(normal=totals)
    # Lower the very first threshold. A positive number just below
    # the clamp may retain the correct RAX, so compare all flags too.
    image=bytearray(p.changes[p.gate])
    image[2]^=1
    broken=replace(p,changes=p.changes|{p.gate:bytes(image)})
    report=arithmetic(raw,broken,negative=True)
    mutant=cases.machine(raw,parts|{name:broken})
    a,b=[run(g,99999,0x202) for g in (old,mutant)]
    changed=[k for k in a if a[k]!=b[k]]
    require(changed==["eflags"],"missing amount witness")
    return dict(normal=totals,negative=report["proof"]["candidate"],changed=changed,amount=99999)
