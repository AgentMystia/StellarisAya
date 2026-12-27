"""Experimental private image slices for the two accepted-insertion CALLs.

No on-disk game image is emitted. Each test maps only its required fragments.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL,build
from . import copy_parent as copy,insert_events as events,paired_stack as history
from .fixed_predicates import Solver
from .register_machine import DIS
from .root_flow import require,take

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/"benchmarks/paired_tail.S"
PLAN = ROOT/"benchmarks/paired-tail-plan.zh-CN.md"
KEY,RECORD = 0x3829c00,0x3829c80
EDGES = {0xa2ae48:KEY,0xa2ae5a:RECORD}
LEAVES = {KEY:0xa2b210,RECORD:0xa2b3b0}
EXITS = dict(key_grow=0xa2b231,key_position=0xa2b2da,record_grow=0xa2b3d3,record_position=0xa2b48f)
PAGE = KEY&-4096
SAVED = tuple("rbp r15 r14 r13 r12 rbx".split())
SIZES = (*range(16),24,31,63)


def build_leaf(role):
    require(role in ("C","Q"),"invalid leaf")
    with TemporaryDirectory() as tmp:
        subprocess.run(["as","--64","--defsym","PRIVATE="+str(int(role=="Q")),
                        SOURCE,"-o","kernel.o"],cwd=tmp,check=True)
        names=[f"--defsym={k}={v:#x}" for k,v in EXITS.items()]
        subprocess.run(["ld","--build-id=none",*names,"-Ttext",hex(KEY),"-e","key",
                        "kernel.o","-o","kernel"],cwd=tmp,check=True)
        linked=ELFFile(BytesIO((Path(tmp)/"kernel").read_bytes()))
        text=linked.get_section_by_name(".text")
        require(text["sh_addr"]==KEY and text["sh_flags"]==6 and
                not any(s["sh_type"] in ("SHT_REL","SHT_RELA") for s in linked.iter_sections()),
                "different helper layout")
        names=linked.get_section_by_name(".symtab")
        lengths={}
        for k,start in (("key",KEY),("record",RECORD)):
            entry,=names.get_symbol_by_name(k)
            require(entry["st_value"]==start and 0<entry["st_size"]<=128,"leaf overflow",k)
            lengths[start]=entry["st_size"]
        data=text.data()
        require(data[lengths[KEY]:128]==b"\xcc"*(128-lengths[KEY]) and
                len(data)==128+lengths[RECORD],"padding changed")
        return data,lengths


class View:
    def __init__(self,stock,role):
        require(build.digest(stock)==ORIGINAL,"wrong original")
        self.role,self.stock=role,stock
        self.pieces={}
        self.lengths={}
        if role=="A":
            return
        code,self.lengths=build_leaf(role)
        require(not any(stock[KEY:KEY+len(code)]),"occupied test address")
        self.pieces[KEY]=code
        for pc,dst in EDGES.items():
            require(take(DIS,stock,pc,f"call {LEAVES[dst]:#x}")==pc+5,"wrong caller")
            self.pieces[pc]=b"\xe8"+pack("<i",dst-pc-5)
        self.check_calls()

    def __len__(self):
        return len(self.stock)

    def __getitem__(self,key):
        require(isinstance(key,slice) and key.start>=0 and key.stop>=key.start and not key.step,"bad slice")
        raw=self.stock[key]
        for pos,data in self.pieces.items():
            lo=max(pos,key.start)
            hi=min(pos+len(data),key.stop)
            if lo<hi:
                raw=raw[:lo-key.start]+data[lo-pos:hi-pos]+raw[hi-key.start:]
        return raw

    def check_calls(self):
        for pc,target in EDGES.items():
            require(take(DIS,self,pc,f"call {target:#x}")==pc+5,"incorrect patched return")
        require(take(DIS,self,0xa2ae4d,"mov esi, dword ptr [rbp + 0x44]",
                     "mov rdi, qword ptr [rsp + 0x38]","lea rdx, [rsp + 0x10]")==0xa2ae5a,
                "wrong record origin")

    def identity(self):
        return {hex(pc):[len(data),build.digest(data)] for pc,data in self.pieces.items()}

    def code(self,start):
        body=self[start:start+self.lengths[start]]
        ops=list(DIS.disasm(body,start))
        require(sum(i.size for i in ops)==len(body),"instruction boundary")
        return ops

def public(log,private,sp):
    # Preserve the order, actual address, access width and value. The *only*
    # projection for Q is the six saved words in this specific activation.
    return [r[1:] for r in log if not (private and sp-56<=r[2]<sp-8)]


def complete(views):
    examples=Counter()
    hashed=sha256()
    images={v.role:copy.Replay(v,[(PAGE,4096)]) for v in views}
    for i,(n,k,scale) in enumerate(copy.native.JOBS):
        modes=sorted(copy.MIXES) if n==7 and k==0 else ("stable",)
        for mode in modes:
            data={label:exe.run(i,mode) for label,exe in images.items()}
            a=data["A"]
            examples["rows"]+=n
            examples["calls"]+=len(a["calls"])
            examples["public"]+=len(a["public"])
            examples["inputs"]+=1
            for name,e in data.items():
                examples["operations_"+name]+=len(images[name].pcs)
                examples["accesses_"+name]+=len(e["events"])
                for key in ("state","stack","calls","heap"):
                    require(e[key]==a[key],"parent disagreement",name,i,mode,key)
                require(public(e["public"],False,0)==public(a["public"],False,0),"nonlocal event",i,mode)
                private=name=="Q" and scale==100000
                require(public(e["events"],private,copy.STACK-128)==
                        public(a["events"],private,copy.STACK-128),"parent events",name,i,mode)
            hashed.update(repr((i,mode,a["state"],a["events"],a["calls"])).encode())
            hashed.update(a["stack"]+a["heap"])
    return dict(counts=dict(examples),reference=hashed.hexdigest())


class Pair(history.Insertion):
    def step(self,vm,addr,size,data):
        if addr-events.B in LEAVES:
            # A helper entry is an ordinary call with the same address on
            # the stack. Keep its relocated PC separately from actual registers.
            self.calls.append((self.snapshot(),bytes(vm.mem_read(events.SP-160,256))))
        super().step(vm,addr,size,data)

    def run(self,*args,**kwargs):
        result=super().run(*args,**kwargs)
        # The old hook only recognizes the original two entry addresses.
        for env,_ in result["calls"]:
            pc=env["rip"]-events.B
            env["rip"]=events.B+LEAVES.get(pc,pc)
        return result


def fields(a,b,private):
    diff=[]
    for name in ("state","calls","callbacks","memory","stack","new","returns"):
        if a[name]!=b[name]:
            diff.append(name)
    if public(a["events"],private,events.SP)!=public(b["events"],private,events.SP):
        diff.append("events")
    if [v[1:] for v in a["faults"]]!=[v[1:] for v in b["faults"]]:
        diff.append("failure")
    return diff


def discrepancy(a,b):
    return {k:[v,b["state"][k]] for k,v in a["state"].items() if v!=b["state"][k]}


def edges(views):
    good=Counter()
    faults={}
    interventions={}
    original=sha256()
    for allow in (False,True):
        engines={v.role:Pair(v,allocate=allow) for v in views}
        for mode in ("copy","scaled"):
            choices=(["full","full_key","full_both"] if allow else
                     [k for k in events.cases(mode) if k!="red_zone"])
            for case in choices:
                for n in SIZES:
                    data={k:exe.run(mode,case,n) for k,exe in engines.items()}
                    a=data["A"]
                    require(bool(a["faults"])==case.startswith("fault"),"unexpected first fault")
                    good["callbacks"]+=len(a["callbacks"])
                    good["inputs"]+=1
                    good["faults"]+=len(a["faults"])
                    good["accesses"]+=len(a["events"])
                    good[case]+=1
                    original.update(repr((mode,case,n,a["state"],a["events"],a["callbacks"])).encode())
                    for label in ("C","Q"):
                        b=data[label]
                        delta=fields(a,b,mode=="copy" and label=="Q")
                        if a["faults"] and mode=="copy":
                            require(delta==["state"] and a["faults"][0][1:]==b["faults"][0][1:],
                                    "unexpected different fault consequence",mode,label,case,delta)
                            row=faults.setdefault(label+"/"+case,dict(n=n,count=0,
                                instruction=[hex(v["faults"][0][0]) for v in (a,b)],
                                registers=discrepancy(a,b)))
                            row["count"]+=1
                        else:
                            require(not delta,"ordinary difference",mode,case,n,label,delta)
            if not allow:
                for i,reg in enumerate(SAVED):
                    data={k:exe.run(mode,"tail",0,i) for k,exe in engines.items()}
                    a=data["A"]
                    for label in ("C","Q"):
                        b=data[label]
                        diff=fields(a,b,label=="Q" and mode=="copy")
                        require(bool(diff)==(mode=="copy" and label=="Q"),"missed slot control",mode,label,reg)
                        interventions[f"{mode}/{reg}/{label}"]=dict(differences=diff,registers=discrepancy(a,b))
    return dict(counts=dict(good),faults=faults,interventions=interventions,reference=original.hexdigest())

class Late(Pair):
    """Change a field at an actual data event, independently of the code address."""
    def access(self,vm,kind,address,size,value,data):
        super().access(vm,kind,address,size,value,data)
        if kind==events.uc.UC_MEM_WRITE and address==events.ROWS+self.n%16+16*self.n:
            if self.at=="length" and not self.hits:
                vm.mem_write(events.DEST+0x44,pack("<I",self.n+1))
                self.hits+=1
        if kind==events.uc.UC_MEM_READ and address==events.DEST+56:
            self.reads+=1
            if self.reads==2 and self.at=="base":
                self.update=True

    def step(self,vm,addr,size,user):
        if self.update:
            self.update=False
            vm.mem_write(events.DEST+56,pack("<Q",events.ROWS+0x600))
            self.hits+=1
        super().step(vm,addr,size,user)

    def execute(self,at,n=1):
        self.at,self.hits,self.reads,self.update=at,0,0,False
        r=self.run("copy","interior" if at=="branch" else "tail",n)
        require(self.hits==int(at in ("length","base")),"missing input event",at,n,self.hits)
        return r


def mutation(view,kind):
    # Deliberate one-instruction defects in a disposable copy.
    target=KEY if kind=="branch" else RECORD
    m=View(view.stock,view.role)
    require(m.identity()==view.identity(),"non-reproducible build")
    changes={"branch":("jne ",lambda b:b"\x74"+b[1:]),
             "stride":("lea rdi, [r9 - 0x10]",lambda b:b[:-1]+b"\xf8"),
             "length":("movsxd r8, dword ptr [rdi + 0x14]",lambda b:bytes.fromhex("4c63c690")),
             "base":("mov rax, qword ptr [rdi + 8]",lambda b:bytes.fromhex("4889d090"))}
    pattern,convert=changes[kind]
    found=[i for i in m.code(target) if (i.mnemonic+" "+i.op_str).startswith(pattern)]
    require(len(found)==(2 if kind=="base" else 1),"mutation target")
    op=found[-1]
    piece=bytearray(m.pieces[KEY])
    off=op.address-KEY
    value=convert(op.bytes)
    require(len(value)==op.size and value!=op.bytes,"wrong mutation size")
    piece[off:off+op.size]=value
    m.pieces[KEY]=bytes(piece)
    return target,m,op.address


def counterexamples(views):
    from .tail_equivalence import proof
    original=views[0]
    results={}
    for current in views[1:]:
        for name in ("branch","length","stride","base"):
            target,bad,pc=mutation(current,name)
            good=Late(original).execute(name)
            normal=Late(current).execute(name)
            require(not fields(good,normal,current.role=="Q"),"changed late input",name)
            wrong=Late(bad).execute(name)
            dif=fields(good,wrong,current.role=="Q")
            require("memory" in dif or "state" in dif,"mutation did not change behavior",name)
            try:
                proof(original,bad,target)
            except ValueError as err:
                require(err.args[0]=="path check" and err.args[2:]==("sat","unsat"),
                        "unexpected proof rejection",err.args)
                failed=err.args[1]
            else:
                raise ValueError("accepted mutant",name)
            results[current.role+"/"+name]=dict(pc=hex(pc),visible=dif,detected=failed,
                registers=discrepancy(good,wrong),
                lengths=[int.from_bytes(d["memory"][0x44:0x48],"little") for d in (good,wrong)],
                memory=[build.digest(d["memory"]) for d in (good,wrong)])
    return results

def theorem(views):
    from .tail_equivalence import proof
    return {v.role:{hex(leaf):proof(views[0],v,leaf) for leaf in LEAVES} for v in views[1:]}


def quick(views):
    data={}
    for v in views:
        parent=copy.Replay(v,[(PAGE,4096)])
        cuts=Pair(v)
        items=[]
        for i,mode in ((1,"stable"),(2,"stable"),(11,"source"),(11,"change_flag"),(11,"row_count")):
            row=parent.run(i,mode)
            value=(row["state"],row["calls"],public(row["public"],False,0))
            items.append(sha256(repr(value).encode()+row["heap"]+row["stack"]).hexdigest())
        data[v.role]=dict(calls=items,faults=[cuts.run("copy",k,0) for k in ("fault_key","fault_row")])
    base=data["A"]
    verdict={}
    for v in views[1:]:
        row=data[v.role]
        require(base["calls"]==row["calls"],"different normal output")
        verdict[v.role]=dict(ordinary=len(row["calls"]),first_error=[
            {k:[hex(x) for x in vals] for k,vals in discrepancy(a,b).items()}
            for a,b in zip(base["faults"],row["faults"],strict=True)])
    return verdict


def verify(stock):
    from . import tail_equivalence
    from benchmarks import paired_tail as native
    views=[View(stock,r) for r in "ACQ"]
    checks=theorem(views)
    bad=counterexamples(views)
    insertions=edges(views)
    compare=complete(views)
    signals=native.faults(stock)
    require(signals==native.faults(stock),"native signal controls changed")
    files=(PLAN,SOURCE,Path(__file__),Path(tail_equivalence.__file__),Path(native.__file__),
           Path(copy.__file__),Path(history.__file__),Path(events.__file__),
           ROOT/"verification/register_machine.py",ROOT/"evidence/modifier-inputs.json")
    return dict(image=ORIGINAL,builds={v.role:v.identity()for v in views},
                formulas=checks,changes=bad,insertions=insertions,complete=compare,native=signals,
                inputs={str(f.relative_to(ROOT)):build.digest(f.read_bytes()) for f in files})


if __name__=="__main__":
    p=ArgumentParser()
    p.add_argument("game",type=Path)
    p.add_argument("--quick",action="store_true")
    args=p.parse_args()
    a=args.game.read_bytes()
    if args.quick:
        result=quick([View(a,k) for k in "ACQ"])
        print(json.dumps(result,indent=1,sort_keys=True))
        raise SystemExit(2 if any(any(v["first_error"]) for v in result.values()) else 0)
    print(json.dumps(verify(a),sort_keys=True,indent=1))
