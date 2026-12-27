"""Identify which incoming constants survive to the original modifier filter.

Inspect the recorded local ELF, never a substring from a rewritten program.
Normal control flow and SysV register preservation are explicit assumptions.
"""
from argparse import ArgumentParser
import json
from pathlib import Path
from struct import unpack
from capstone import CS_GRP_CALL
from .fixed_predicates import Solver
from patcher import ORIGINAL,build
from . import copy_parent as old
from .contracts import register
from .root_flow import require,take
from .year_hot_origins import DIS,Frames,direct

START = 0xa2acb0
LOOP = 0xa2ae0d
SITES = {
    0xa27bff: (0xa27ab0,0xa27bec,["mov rdi, rbx","mov rsi, r15"]),
    0xa3ea23: (0xa3e980,0xa3ea16,[]),
    0x2284fdf: (0x2284f10,0x2284fcc,["mov rdi, r15","mov rsi, r14"]),
}
FILTER = ("movsxd rcx, dword ptr [rsp + 0x18]","mov dword ptr [rsp + 0xc], ecx",
          "imul rcx, rcx, 0xb0","mov ecx, dword ptr [rax + rcx + 0x9c]",
          "test ecx, r15d","je 0xa2ae00","and ecx, ebx","jne 0xa2ae00")
ANCHOR = 0xa2ae3b


def arguments(blob):
    out = {}
    for pc,(_,lo,moves) in SITES.items():
        end = take(DIS,blob,lo,"mov edx, 0x186a0",*moves,"mov ecx, 0xffffffff","xor r8d, r8d")
        require(end==pc and take(DIS,blob,end,"call 0xa2acb0")==pc+5,"caller")
        out[hex(pc)] = build.digest(blob[lo:pc+5])
    return out


def control(blob):
    fingerprints = arguments(blob)
    frames = Frames(blob)
    fn = frames.routine(START)
    require(fn.start==START and not fn.unresolved and not fn.exits,"open parent")
    domain = set(range(START,fn.stop))
    for pc,(_,lo,_) in SITES.items():
        domain.update(range(lo,pc+5))
    hits,info = frames.incoming(domain)
    require(not any(info[k] for k in ("relocations","unframed","exports")),"nonlocal target")
    external = {}
    for pc,caller in sorted(hits.items()):
        op = caller.code[pc]
        target = direct(op)
        if pc in SITES:
            loc,lo,seq = SITES[pc]
            require(caller.start==loc and pc in caller.reached and op.group(CS_GRP_CALL)
                    and target==START,"wrong incoming edge")
            require(caller.suffix(pc,len(seq)+3)[0].address==lo,"bypassed setup")
            external[hex(pc)] = dict(frame=hex(loc),setup=hex(lo),hash=fingerprints[hex(pc)])
        elif target in {v[1] for v in SITES.values()}:
            require(caller.start in {v[0] for v in SITES.values() if target==v[1]} and
                    pc in caller.pred[target],"external argument block entry")
        else:
            require(caller.start==START and target!=START and pc in fn.pred[target],
                    "entry to interior",hex(pc),hex(target))
    require(set(external)==set(fingerprints),"absent caller")
    # The saves dominate the filter. Walk every path backwards, including the
    # scale and reject loops. The two POPs do not lead back to either TEST.
    require(take(DIS,blob,START,"push rbp","push r15","push r14","push r13","push r12",
                 "push rbx","sub rsp, 0x48","mov ebx, r8d","mov r15d, ecx",
                 "mov qword ptr [rsp + 0x30], rdx")==0xa2acc9,"mask entry")
    require(take(DIS,blob,0xa2ade8,"mov rcx, qword ptr [rsp + 0x30]",
                 "cmp rcx, 0x186a0","jne 0xa2ae68")==0xa2adf6,"scale gate")
    require(take(DIS,blob,0xa2ae1b,*FILTER)==ANCHOR,"unit gate")
    require(take(DIS,blob,0xa2af3e,*[m.replace("0xa2ae00","0xa2af27") for m in FILTER])==
            0xa2af5e,"scale filter")
    coverage = {}
    for end in (0xa2ae32,0xa2af55):
        ops = fn.interval(START,end)
        writes = [hex(i.address) for i in ops if
                  {register(i.reg_name(k)) for k in i.regs_access()[1]} & {"rbx","r15"}]
        require(writes==["0xa2acbe","0xa2acc1"],"mask clobber")
        supp = fn.interval(0xa2acc4,end)
        require(0xa2acc4 in fn.reached,"missing save")
        coverage[hex(end)] = dict(through=len(ops),after_save=len(supp),assign=writes,
                    calls=[hex(t.address) for t in supp if t.group(CS_GRP_CALL)])
    return dict(entry=external,body=fn.digest,filters=coverage,
                entry_candidates=info,internal_edges=len(hits)-len(external))


def truth():
    solver=Solver()
    def solve(include,exclude,bound="true"):
        script=f"""(reset) (set-logic QF_BV) (declare-const f (_ BitVec 32))
        (assert {bound})
        (assert (xor (distinct f #x00000000)
          (and (distinct (bvand f #x{include:08x}) #x00000000)
               (= (bvand f #x{exclude:08x}) #x00000000))))
        (check-sat)"""
        return solver.run(solver.ctx,script.encode()).decode().strip()
    try:
        actual=solve(0xffffffff,0)
        require(actual=="unsat","nonzero specialization")
        controls=[]
        for bits,include,exclude in ((0x80000000,0x7fffffff,0),(1,0xffffffff,1)):
            require(solve(include,exclude,f"(= f #x{bits:08x})")=="sat","undetected bad mask")
            controls.append([bits,include,exclude])
        return dict(word=32,equality=actual,counterexamples=controls)
    finally:
        solver.close()


class Probe(old.Replay):
    def inspect(self,change,flags=1):
        index=old.native.JOBS.index((1,0,100000))
        vm=self.vm
        vm.context_restore(self.empty)
        buf=old.make_case(index)
        vm.mem_write(old.PTR,bytes(buf))
        vm.mem_write(old.DEFS+571*176+156,old.point32(flags))
        vm.mem_write(old.STACK-384,b"\xbd"*384)
        vm.mem_write(old.STACK-8,old.point64(old.STOP))
        registers=old.blocks.registers(old.Random(27144646+index))
        registers.update(rdi=old.DEST,rsi=old.SRC,rdx=100000,rcx=0xffffffff,r8=0,rsp=old.STACK-8)
        for name,value in registers.items():
            vm.reg_write(old.REG[name],value)
        vm.reg_write(old.x86.UC_X86_REG_MXCSR,0x1f80)
        self.kind="stable"
        self.done=False
        self.pcs,self.public,self.all,self.calls=[],[],[],[]
        self.change,self.fired=change,0
        vm.emu_start(old.B+START,0,count=10000)
        require(vm.reg_read(old.REG["rip"])==old.STOP and vm.reg_read(old.REG["rsp"])==old.STACK
                and self.fired==int(change is not None),"incomplete")
        read=lambda fmt,at,n:unpack(fmt,vm.mem_read(at,n))[0]
        result=dict(flags=flags,key_length=read("<I",old.KEY,4),count=read("<I",old.ROW,4),
                    amount=read("<q",old.R0,8),path="scale" if 0xa2ae68 in self.pcs else "unit",
                    calls=[hex(i[0]) for i in self.calls])
        return result

    def step(self,vm,pc,size,user):
        super().step(vm,pc,size,user)
        if self.pc==0xa2ade8 and self.change:
            # Controlled disturbance just before the original reload.
            base=vm.reg_read(old.REG["rsp"])
            require(bytes(vm.mem_read(base+48,8))==old.point64(100000),"wrong scale slot")
            if self.change=="half":
                vm.mem_write(base+48,old.point64(50000))
            elif self.change=="key":
                vm.mem_write(old.KEY,old.point32(1))
            else:
                raise ValueError(self.change)
            self.fired+=1


def experiment(blob):
    probe=Probe(blob)
    basic=probe.inspect(None)
    high=probe.inspect(None,0x80000000)
    zero=probe.inspect(None,0)
    scale=probe.inspect("half")
    key=probe.inspect("key")
    require(basic["amount"]==high["amount"]==-123498769 and basic["calls"]==
            high["calls"]==["0xa2ae48","0xa2ae5a"] and zero["calls"]==[]
            and zero["key_length"]==zero["count"]==0,"flags")
    require(scale["path"]=="scale" and scale["amount"]==-61749384 and
            scale["calls"]==["0xa2aeff","0xa2af11"],"scale not live")
    require(key["key_length"]==2 and key["count"]==1,"hidden length")
    pair=old.native.JOBS.index((7,0,100000))
    repeated=old.Replay(blob)
    calls=[len(repeated.run(pair,k)["calls"]) for k in ("stable","change_flag")]
    require(calls==[14,12],"later flag not live")
    return dict(ordinary=basic,high=high,zero=zero,scale=scale,changed_key=key,later_calls=calls)


def audit(blob):
    require(build.digest(blob)==ORIGINAL,"not stock")
    return dict(image=ORIGINAL,control=control(blob),predicate=truth(),observations=experiment(blob))


if __name__=="__main__":
    p=ArgumentParser()
    p.add_argument("image",type=Path)
    print(json.dumps(audit(p.parse_args().image.read_bytes()),sort_keys=True,indent=1))
