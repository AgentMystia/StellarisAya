"""The signed division and the local stream in the trade threshold decision."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack

import unicorn as uc

from patcher import ORIGINAL,V23S,V24E,angle_product,motion_local
from . import fixed_predicates, random_contract, random_event_fixture as fixture
from .blocks import B,REG,SP
from .root_flow import require
from .trade_decision import Decision,BEGIN,AFTER,CHOICE,GATE,SKIP,MASK,STREAM


def signed_effect(state,stream,score,divisor):
    """Full signed RAX, all signed 32-bit divisors, even zero."""
    require(0<=state<=MASK and 0<=stream<=MASK and -(1<<63)<=score<1<<63 and
            -(1<<31)<=divisor<1<<31,"integer domain")
    draw=fixture.word(state,stream)&0x7fffffff
    result=dict(after=(state+1)&MASK,stream=stream,threshold=20 if score>0 else 100,draw=draw)
    if divisor==0:
        return result|dict(fault=True)
    q,r=divmod(draw,abs(divisor))
    return result|dict(fault=False,quotient=q if divisor>0 else -q,remainder=r,
                       passed=r<result["threshold"])


def proof():
    solver=fixed_predicates.Solver()
    evidence={}
    def prove(name,text,expected="unsat"):
        raw="(reset)(set-option :timeout 5000)(set-logic QF_BV)"+text+"(check-sat)"
        status=solver.run(solver.ctx,raw.encode()).decode().strip()
        require(status==expected,name,status)
        evidence[name]=dict(status=status,query=sha256(raw.encode()).hexdigest())
    try:
        # Apply the low-word projection twice, with arbitrary second multiplicands.
        prove("low_product","""
            (declare-const x (_ BitVec 64))(declare-const y (_ BitVec 64))
            (assert (distinct ((_ extract 31 0) (bvmul x y))
                   (bvmul ((_ extract 31 0) x) ((_ extract 31 0) y))))""")
        prove("nonnegative_draw","""
            (declare-const p (_ BitVec 32))
            (define-fun t () (_ BitVec 32) (bvmul p #x92d68ca2))
            (define-fun a () (_ BitVec 32) (bvlshr t #x00000008))
            (define-fun r () (_ BitVec 32) (bvxor (bvand t #x7ffffffe) a))
            (assert (or (bvslt r #x00000000)
                        (distinct r (bvand (bvxor t a) #x7fffffff))))""")
        base="""
            (declare-const score (_ BitVec 64))(declare-const r (_ BitVec 32))
            (assert (bvsge r #x00000000))
            (define-fun positive () Bool (and (not (= score #x0000000000000000))
                                              (= ((_ extract 63 63) score) #b0)))
            (define-fun h () (_ BitVec 32) (ite positive #x00000014 #x00000064))
            (define-fun accept () Bool (bvslt (bvsub r h) #x00000000))"""
        prove("branch",base+"""
            (assert (or (xor positive (bvsgt score #x0000000000000000))
                        (xor accept (bvult r h))))""")
        prove("zero_score",base+"""
            (assert (and (= score #x0000000000000000) (xor accept (bvult r #x00000014))))""","sat")
        prove("equal_threshold",base+"""
            (assert (and (= r h) (xor accept (bvule r h))))""","sat")
        prove("wrap","""
            (declare-const x (_ BitVec 32))
            (assert (distinct (bvadd x #x00000001)
                 ((_ extract 31 0) (bvadd ((_ zero_extend 1) x) (_ bv1 33)))))""")
    finally:
        solver.close()
    return evidence


def exercise(model):
    vm=model.vm
    hits=[]
    def fault(machine,number,_):
        hits.append((number,machine.reg_read(REG["rip"])-B))
        machine.emu_stop()
    handle=vm.hook_add(uc.UC_HOOK_INTR,fault)
    results=[]
    try:
        for state in (0,1,(1<<31)-1,1<<31,MASK-1,MASK):
            for stream in (0,1,STREAM,MASK):
                for score in (-(1<<63),-1,0,1,1<<32,(1<<63)-1):
                    for divisor in (-(1<<31),-3500,-1,0,1,19,20,21,100,3500,(1<<31)-1):
                        wanted=signed_effect(state,stream,score,divisor)
                        hits.clear()
                        vm.context_restore(model.clean)
                        vm.mem_write(SP+0x78,pack("<II",state,stream))
                        vm.reg_write(REG["rsp"],SP)
                        vm.reg_write(REG["r12"],(0xabcd<<32)|(divisor&MASK))
                        vm.reg_write(REG["rax"],score&((1<<64)-1))
                        vm.emu_start(B+CHOICE,B+GATE,count=320)
                        a,b=unpack("<II",vm.mem_read(SP+0x78,8))
                        require((a,b)==(wanted["after"],stream) and vm.reg_read(REG["rsp"])==SP and
                                vm.reg_read(REG["rbx"])==wanted["threshold"],"local state")
                        if divisor:
                            require(not hits and vm.reg_read(REG["rip"])==B+GATE and
                                    vm.reg_read(REG["rax"])==wanted["quotient"]&MASK and
                                    vm.reg_read(REG["rdx"])==wanted["remainder"],"signed division")
                            vm.emu_start(B+GATE,0,count=2)
                            require(vm.reg_read(REG["rip"])==B+(model.take if wanted["passed"] else SKIP),
                                    "threshold continuation")
                        else:
                            require(hits==[(0,GATE-3)] and vm.reg_read(REG["rax"])==wanted["draw"] and
                                    vm.reg_read(REG["rdx"])==0,"fault after draw")
                        results.append(wanted)
    finally:
        vm.hook_del(handle)
    return dict(inputs=len(results),faults=sum(r["fault"] for r in results),
                accepted=sum(bool(r.get("passed")) for r in results),
                digest=sha256(json.dumps(results,sort_keys=True,separators=(",",":")).encode()).hexdigest())


def identify(image):
    expect=random_contract.expect
    for addr,stop,zero in ((0x348d110,0x348d13d,True),(0x348d140,0x348d166,False)):
        ops=["push rbx","sub rsp, 0x10","mov rbx, rdi"]
        if zero:
            ops.append("mov qword ptr [rdi], 0")
        require(expect(image,addr,*ops,"mov dword ptr [rsp + 8], esi","mov dword ptr [rsp + 0xc], 0x5ea6ba9f",
                       "lea rdi, [rsp + 8]","call 0x3497a10","mov dword ptr [rbx], eax","add rsp, 0x10",
                       "pop rbx","ret")==stop,"constructor or reseed")
    return True


def audit(paths):
    require(set(paths) in (set("AES"),set("AM"),set("AL")),"trade cohort")
    raw=paths["A"].read_bytes()
    require(sha256(raw).hexdigest()==ORIGINAL,"expected original")
    spec=proof()
    matrix={}
    for key,identity in (("A",ORIGINAL),("E",V24E),("S",V23S),("M",angle_product.PRODUCT),
                         ("L",motion_local.PRODUCT)):
        if key not in paths:
            continue
        image=paths[key].read_bytes()
        require(sha256(image).hexdigest()==identity,"comparison product")
        model=Decision(image)
        require(raw[BEGIN:model.take]==image[BEGIN:model.take] and identify(image),"changed trade instructions")
        core=random_contract.core(raw,image)
        matrix[key]=dict(identity=identity,core=sha256(json.dumps(core,sort_keys=True).encode()).hexdigest(),
                         positions=core["positions"],functions=len(core["contracts"]),
                         fields=model.formulas,exits=exercise(model))
        require(matrix[key]==matrix["A"]|dict(identity=identity),"different observations")
    return dict(rows=matrix,proof=spec,regions=[[hex(BEGIN),hex(AFTER)],[hex(CHOICE),hex(model.take)]])


if __name__=="__main__":
    arg=ArgumentParser(description=__doc__)
    for role in "AES":
        arg.add_argument(role,type=Path)
    print(json.dumps(audit(vars(arg.parse_args())),sort_keys=True,indent=1))
