"""Preserve the ordered prefix of pending offers up to the first timing pass."""
import json
from pathlib import Path
import sys

if __package__:
    from . import country_rolls as cr
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import country_rolls as cr

sim,check,X,BASE = cr.sim,cr.check,cr.X,cr.BASE
START,TEST,ADVANCE,SELECT,FINISH = 0x197f9c1,0x197fa2a,0x197fa10,0x197fac0,0x197fb5f


def loop(data):
    cr.bindings(data)
    # This comparison starts after the earlier pass and controller getter.
    cr.expect(data,0x197f9a5,"mov rdi, rbp","call 0x197fc50",
              "mov qword ptr [rsp + 0x30], rbp","mov rdi, qword ptr [rbp + 8]",
              "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x38]",
              "mov qword ptr [rsp + 0x70], rax")
    cr.expect(data,START,"mov r12, qword ptr [rsp + 8]","mov ebx, dword ptr [r12 + 0x1d9c]",
              "test ebx, ebx","jle 0x197fb5f","shl rbx, 4","xor r15d, r15d",
              "lea r14, [rip + 0x318cf1c]","lea rbp, [rsp + 0x38]",
              "lea rax, [rip + 0x2bff718]","add rax, 0x10","mov qword ptr [rsp + 0x68], rax",
              "jmp 0x197fa1d")
    cr.expect(data,FINISH,"mov rdi, rsp","call 0xee38c0")
    cr.expect(data,SELECT,"mov rdi, r13","call 0x195b780","mov rsi, qword ptr [r13 + 0x30]")


def prefix(days,state,instant=False):
    current = state
    selected = None
    draws,visited = [],[]
    for i,remaining in enumerate(days):
        visited.append(i)
        result = cr.predict(cr.DATE,cr.DATE+24*remaining,180,7,current,instant)
        current = result["after"],result["stream"]
        if result["draw"] is not None:
            draws.append(result["draw"])
        if result["ready"]:
            selected = i
            break
    return dict(visited=visited,selected=selected,after=list(current),draws=draws,
                remainders=[word%180 for word in draws])


class Pending(cr.Minister):
    def __init__(self,data):
        super().__init__(data)
        self.country = self.alloc(0x1e00)
        self.vector = self.alloc(16*8)
        self.proposals = [self.alloc(0x80) for _ in range(8)]
        self.watch(TEST,self.visit)
        self.watch(FINISH,self.stop)

    def visit(self,u,pc,size,user):
        ptr = u.reg_read(X.UC_X86_REG_R13)
        i = self.proposals.index(ptr)
        check(u.reg_read(X.UC_X86_REG_R15)==16*i,"proposal order")
        self.visits.append(i)

    def stop(self,u,pc,size,user):
        if pc!=BASE+ADVANCE:
            u.emu_stop()

    def sample(self,days,state,instant=False):
        check(len(days)<=len(self.proposals),"too many fixture offers")
        answer = prefix(days,state,instant)
        self.write(self.controller+0x32c,sim.pack(*state,2,21,231))
        self.write(self.country+0x1d90,sim.q(self.vector)+sim.pack(8,len(days)))
        for j,t in enumerate(days):
            proposal = self.proposals[j]
            self.write(self.vector+16*j,sim.q(j+1,proposal))
            self.write(proposal+0x30,sim.q(0x100000000+j)+sim.pack(cr.DATE+24*t))
        self.write(self.world+0xc0,sim.pack(cr.DATE))
        for pos,value in ((cr.INSTANT,int(instant)),(cr.DURATION,180),(cr.COOLDOWN,7)):
            self.write(BASE+pos,sim.pack(value))
        sp = sim.TOP-0x10000
        self.write(sp,bytes(0x80))
        self.write(sp+8,sim.q(self.country))
        self.write(sp+0x30,sim.q(self.subject))
        self.stores,self.draws,self.before,self.error,self.visits = [],[],[],None,[]
        u = self.uc
        u.context_restore(self.old)
        u.reg_write(X.UC_X86_REG_RSP,sp)
        u.emu_start(BASE+START,sim.STOP,count=3000)
        pc = u.reg_read(X.UC_X86_REG_RIP)-BASE
        check(not self.imports and self.error is None and pc in (FINISH,SELECT),"unexpected exit")
        selected = self.proposals.index(u.reg_read(X.UC_X86_REG_R13)) if pc==SELECT else None
        check(self.visits==answer["visited"] and selected==answer["selected"],"timing prefix")
        check(self.draws==answer["draws"] and list(self.state(self.private))==answer["after"],
              "private progression")
        check(self.stores==[(self.private,4,(state[0]+j+1)&sim.MASK)
                            for j in range(len(self.draws))],"visible write order")
        if selected is not None:
            check(self.get(self.proposals[selected]+0x30)==0x100000000+selected,"action identity")
        return dict(input=list(state),remaining=days,instant=instant,**answer)


def verify(stock,v9,candidate, *, v11=False):
    images = stock,v9,candidate
    hashes = [cr.od.digest(x) for x in images]
    check(hashes==[cr.rc.patch.SHA,cr.od.V9,cr.od.candidate_hash(v11)],"input identity")
    for index,data in enumerate(images):
        loop(data)
        with Pending(data) as g:
            cases = {
                "empty":g.sample([],cr.STATE_A),
                "expiry":g.sample([180,179,0],cr.STATE_A),
                "every_waits":g.sample([173,173,173],cr.STATE_B),
                "instant":g.sample([180],cr.STATE_B,True),
                "a":g.sample([150,150,40,40],cr.STATE_A),
                "b":g.sample([150,150,40,40],cr.STATE_B),
                "wrap":g.sample([172,170,100],(sim.MASK,cr.STATE_A[1])),
            }
        if not index:
            original = cases
        else:
            check(cases==original,"changed incoming response path")
    a,b = original["a"],original["b"]
    check(a["after"]==b["after"]==[17426793,16777225] and
          (a["selected"],b["selected"])==(2,3) and
          a["remainders"]==[129,39,82] and b["remainders"]==[130,129,39,82],
          "missing convergence witness")
    return dict(images=hashes,cases=original,
                scope="Incoming timer loop until a proposal qualifies for evaluation or "
                      "the vector ends. The comparison does not predict whether a later "
                      "scoring function would accept, refuse or defer an offer.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
