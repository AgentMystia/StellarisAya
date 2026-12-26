"""Visibility at the sibling call, including the first inaccessible byte.

Ordinary private objects, a stable method slot, and a usable SysV stack.
Only the verified leaf can be skipped. Unknown methods are observed at
their actual entry with the original receiver and return continuation.
"""
from hashlib import sha256
import unicorn as uc

from patcher import ORIGINAL, V12U, V13, RESEARCH, PRECISE_BUILDS
from . import fixed_predicates, observer_flow
from .blocks import B, END, HEAP, REG, SP, Guest, q

SITE, HIT, EMPTY = 0x3613730, 0x3613747, 0x3613ab2
GET, OTHER = 0x1e9bd00, 0x1e9bd10


def page_proof():
    # The AND operates on EDI, but the actual object address is 64-bit.
    pre = """(reset) (set-logic QF_BV)
        (declare-const p (_ BitVec 64))
        (define-fun off () (_ BitVec 32) (bvand ((_ extract 31 0) p) #x00000fff))
        (define-fun last () (_ BitVec 64) (bvadd p (_ bv185 64)))
        (define-fun same () Bool (= ((_ extract 63 12) last) ((_ extract 63 12) p)))"""
    result = {}
    solver = fixed_predicates.Solver()
    try:
        for bound, expected in ((3910,"unsat"), (3911,"sat")):
            query = pre+f"(assert (xor same (bvule off (_ bv{bound} 32)))) (check-sat)"
            status = solver.run(solver.ctx,query.encode()).decode().strip()
            assert status==expected, (bound,status)
            result[hex(bound)] = status
    finally:
        solver.close()
    return result


class Receiver(Guest):
    def __init__(self, data):
        super().__init__(data)
        self.data = data
        self.enter = B+SITE
        self.exits = [B+pc for pc in (HIT,EMPTY,OTHER)]
        self.uc.ctl_set_exits(self.exits)
        self.uc.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,self.failed)
        self.uc.hook_add(uc.UC_HOOK_CODE,self.called,begin=B+GET,end=B+GET)

    def called(self,*args):
        self.calls += 1

    def failed(self,vm,access,address,width,value,unused):
        pc = vm.reg_read(REG["rip"])-B
        # The same first object load is relocated on the in-page path.
        # The getter itself must always fault at its *native* instruction.
        if address==self.obj:
            observer_flow.block(self.data,pc,"mov rax, qword ptr [rdi]")
            pc = 0x361373e
        self.faults.append((address-self.obj,width,pc))
        return False

    def observe(self, keep, method=GET, value=1):
        self.obj = END-keep if keep is not None else 0
        self.calls, self.faults = 0,[]
        vt = HEAP+0x280
        self.uc.mem_write(vt+128,q(B+method))
        if keep:
            self.uc.mem_write(self.obj,(q(vt)+bytes(177)+bytes([value])+bytes(6))[:keep])
        self.uc.mem_write(SP-8,bytes(32))
        try:
            pc = self.run(dict(rdi=self.obj,rsp=SP,rax=0,eflags=0x202))
        except RuntimeError as ex:
            if not isinstance(ex.__cause__,uc.UcError) or len(self.faults)!=1:
                raise
            pc = self.faults[0][2]
        assert self.uc.mem_read(SP+16,8)==q(self.obj)
        assert self.uc.reg_read(REG["rdi"])==self.obj
        depth = SP-self.uc.reg_read(REG["rsp"])
        if depth:
            assert depth==8 and self.uc.mem_read(SP-8,8)==q(B+HIT)
        return pc,self.uc.reg_read(REG["rax"]),depth,tuple(self.faults)


def verify(stock, previous, new, *, candidate=V13):
    assert candidate in {RESEARCH[v] for v in PRECISE_BUILDS}
    assert [sha256(x).hexdigest() for x in (stock,previous,new)]==[ORIGINAL,V12U,candidate]
    # Includes all normal successor edges and scratch liveness up to reload.
    structure = observer_flow.verify(stock,new,strict=True,current=True,precise=True)
    original, old, patch = map(Receiver,(stock,previous,new))
    assert original.observe(None)==patch.observe(None)==(EMPTY,0,0,())
    traces = []
    for method in (GET,OTHER):
        for keep in range(193):
            ref = original.observe(keep,method)
            assert ref==patch.observe(keep,method), (method,keep,ref)
            if keep<8:
                assert ref[0]==0x361373e and ref[3][0][1]==8
            elif method==OTHER:
                assert ref[0]==OTHER and ref[2]==8
            elif keep<186:
                assert ref[2:]==(8,((185,1,GET),)) and patch.calls==1
            else:
                assert ref[0]==HIT and original.calls==1 and patch.calls==0
            traces.append(ref)
    for value in range(256):
        result = original.observe(186,value=value)
        assert result==patch.observe(186,value=value) and result[1]&255==value
    witness = old.observe(128)[3]
    assert len(witness)==1 and witness[0][:2]==(128,8)
    return dict(scope=__doc__.strip(),pages=page_proof(),prefixes=len(traces),values=256,
                null=1,control_v12u=witness,observations=sha256(repr(traces).encode()).hexdigest(),
                flow=structure["sites"][hex(SITE)])
