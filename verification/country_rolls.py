"""Country-private random draws at the diplomatic response window.

Use the standalone function and each inlined comparison up to the caller's
decision, without attempting the subsequent scoring or sending a message.
The controller and the pending proposal are local fixture objects.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from . import random_contract as rc, ordered_delta as od, fixed_predicates as fp
    from .weight_arithmetic import signed,trunc
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import random_contract as rc
    import ordered_delta as od
    import fixed_predicates as fp
    from weight_arithmetic import signed,trunc

sim,check,expect = rc.sim,rc.check,rc.expect
MASK,BASE = sim.MASK,sim.BASE
WORLD,DURATION,COOLDOWN,INSTANT = 0x4acf698,0x4b10e48,0x4b0c920,0x4b0c900
ROUTES = {
    "function":(0x197ff60,0x197ffd4,sim.STOP,sim.STOP),
    "incoming":(0x197fa2a,0x197fa9f,BASE+0x197fac0,BASE+0x197fa10),
    "other":(0x197fe5c,0x197fed2,BASE+0x197fee0,BASE+0x197fd10),
}
DATE = 43800000+24*835558
STATE_A = (17426790,16777225)
STATE_B = (17426789,16777225)
WEEK_DATE = 43800000+24*835591
WEEK_A = (17256561,16777221)
WEEK_B = (17256555,16777221)


def clock(data):
    expect(data,0x11902c0,"lea eax, [rsi + rsi*2]","shl eax, 3","add dword ptr [rdi], eax","ret")
    expect(data,0x118fb60,"mov eax, dword ptr [rdi]","sub eax, dword ptr [rsi]","cdqe",
           "imul rax, rax, 0x2aaaaaab","mov rcx, rax","shr rcx, 0x3f","sar rax, 0x22",
           "add eax, ecx","ret")
    expect(data,0x34361b0,"mov eax, 0x32c","add rax, qword ptr [rdi + 8]",
           "mov rdi, rax","jmp 0x3497a90")
    # A negative delta is rounded toward zero after high multiplication.
    # At INT_MIN the positive reciprocal error reaches one numerator unit.
    # 2**31 mod 24 is 8, so the extra unit cannot reach a quotient boundary.
    check(0x2aaaaaab*24==(1<<34)+8 and (1<<31)%24==8,"date reciprocal")
    check(((1<<31)-1)*8<(1<<34) and (1<<31)*8==(1<<34),"date bounds")
    check((1<<31)*0x2aaaaaab<1<<63,"signed product")


def bindings(data):
    clock(data)
    expect(data,0x197ff60,"push rbp","push r15","push r14","push rbx","sub rsp, 0x18",
           "mov rax, rsi","lea rcx, [rip + 0x314f724]","mov rcx, qword ptr [rcx]",
           "mov ebx, dword ptr [rcx + 0xc0]","mov dword ptr [rsp + 0x10], ebx",
           "lea rcx, [rip + 0x3190ec0]","mov ebp, dword ptr [rcx]",
           "lea rcx, [rip + 0x318c98f]","mov esi, dword ptr [rcx]",
           "mov ecx, dword ptr [rax + 0x38]","mov dword ptr [rsp + 8], ecx","mov al, 1",
           "cmp ebx, ecx","jge 0x197ffdc","mov r15, rdi","mov dword ptr [rsp], ecx",
           "sub esi, ebp","mov rdi, rsp","call 0x11902c0","cmp ebx, dword ptr [rsp]",
           "jge 0x197ffb9","xor eax, eax","jmp 0x197ffdc","lea rdi, [rsp + 8]",
           "lea rsi, [rsp + 0x10]","call 0x118fb60","mov r14d, eax","mov rdi, r15",
           "call 0x34361b0","cdq","idiv ebp","cmp r14d, edx","setl al",
           "add rsp, 0x18","pop rbx","pop r14","pop r15","pop rbp","ret")
    expect(data,0x197f9dd,"lea r14, [rip + 0x318cf1c]")
    expect(data,0x197f9fb,"mov r12, qword ptr [rsp + 8]","lea rbp, [rsp + 0x38]",
           "nop word ptr cs:[rax + rax]","nop","add r15, 0x10","cmp rbx, r15",
           "je 0x197fb5f","mov rax, qword ptr [r12 + 0x1d90]",
           "mov r13, qword ptr [rax + r15 + 8]","cmp dword ptr [r14], 0","jne 0x197fac0",
           "lea rax, [rip + 0x314fc5d]","mov rax, qword ptr [rax]",
           "mov ebp, dword ptr [rax + 0xc0]","mov dword ptr [rsp + 0x38], ebp",
           "lea rax, [rip + 0x31913f9]","mov ecx, dword ptr [rax]",
           "lea rax, [rip + 0x318cec8]","mov esi, dword ptr [rax]",
           "mov eax, dword ptr [r13 + 0x38]","mov dword ptr [rsp + 0x28], eax",
           "cmp ebp, eax","jge 0x197fab6","mov dword ptr [rsp + 0x18], eax",
           "mov r12d, ecx","sub esi, ecx","lea rdi, [rsp + 0x18]","call 0x11902c0",
           "cmp ebp, dword ptr [rsp + 0x18]","jl 0x197f9fb","lea rdi, [rsp + 0x28]",
           "lea rsi, [rsp + 0x38]","call 0x118fb60","mov ebp, eax",
           "mov rdi, qword ptr [rsp + 0x30]","call 0x34361b0","cdq","idiv r12d",
           "cmp ebp, edx","mov r12, qword ptr [rsp + 8]","lea rbp, [rsp + 0x38]",
           "jge 0x197fa10","jmp 0x197fac0","mov r12, qword ptr [rsp + 8]",
           "lea rbp, [rsp + 0x38]","mov rdi, r13","call 0x195b780")
    expect(data,0x197fe5c,"lea rax, [rip + 0x314f835]","mov rax, qword ptr [rax]",
           "mov edx, dword ptr [rax + 0xc0]","mov dword ptr [rsp + 0x20], edx",
           "lea rax, [rip + 0x3190fd1]","mov ecx, dword ptr [rax]",
           "lea rax, [rip + 0x318caa0]","mov esi, dword ptr [rax]",
           "mov eax, dword ptr [r13 + 0x38]","mov dword ptr [rsp + 0x18], eax",
           "cmp edx, eax","jge 0x197fee0","mov dword ptr [rsp + 8], eax",
           "mov dword ptr [rsp + 0x10], ecx","sub esi, ecx","lea rdi, [rsp + 8]",
           "mov dword ptr [rsp + 4], edx","call 0x11902c0","mov eax, dword ptr [rsp + 4]",
           "cmp eax, dword ptr [rsp + 8]","jl 0x197fd10","lea rdi, [rsp + 0x18]",
           "lea rsi, [rsp + 0x20]","call 0x118fb60","mov dword ptr [rsp + 4], eax",
           "mov rdi, qword ptr [rsp + 0x28]","call 0x34361b0","cdq","idiv dword ptr [rsp + 0x10]",
           "cmp dword ptr [rsp + 4], edx","jge 0x197fd10","mov rdi, rbx",
           "mov rsi, r13","xor edx, edx","call 0x1955360")
    for world,duration,cooldown in (
        (0x197ff74+0x314f724,0x197ff88+0x3190ec0,0x197ff91+0x318c98f),
        (0x197fa3b+0x314fc5d,0x197fa4f+0x31913f9,0x197fa58+0x318cec8),
        (0x197fe63+0x314f835,0x197fe77+0x3190fd1,0x197fe80+0x318caa0)):
        check((world,duration,cooldown)==(WORLD,DURATION,COOLDOWN),"wrong timing source")
    check(0x197f9e4+0x318cf1c==INSTANT,"instant diplomacy address")

def predict(today,deadline,duration,cooldown,state,instant=False):
    """Signed dates compare before taking a wrapped difference."""
    check(all(signed(x,32)==x for x in (today,deadline,duration,cooldown)),"input width")
    count,stream = state
    start = signed(deadline+24*(cooldown-duration),32)
    ready = bool(instant or today>=deadline)
    take = not ready and today>=start
    drawn = remaining = remainder = None
    if take:
        remaining = trunc(signed(deadline-today,32),24)
        drawn = sim.word(count,stream)&0x7fffffff
        count = (count+1)&MASK
        if duration==0:
            ready = None  # integer divide exception after the draw
        else:
            remainder = drawn%abs(duration)
            ready = remaining<remainder
    return dict(first=start,draw=drawn,remaining=remaining,remainder=remainder,ready=ready,
                after=count,stream=stream,next_i31=sim.word(count,stream)&0x7fffffff)


def separating_days(a,b,duration=180,cooldown=7):
    """Closed interval, for aligned unexpired dates in the ordinary window."""
    check(0<=cooldown<duration<1<<31,"invalid ordinary timing window")
    left,right = sorted((sim.word(k,s)&0x7fffffff)%duration for k,s in (a,b))
    lo,hi = max(1,left),min(duration-cooldown,right-1)
    return [lo,hi] if lo<=hi else None


class Minister(sim.Guest):
    def __init__(self,data):
        super().__init__(data)
        self.world,self.subject,self.controller,self.action = [self.alloc(n)
                                                 for n in (0x200,0x40,0x620,0x80)]
        self.private = self.controller+0x32c
        self.write(BASE+WORLD,sim.q(self.world))
        self.write(self.subject+8,sim.q(self.controller))
        self.write(self.controller+0x49c,sim.pack(4288916264,16777225))
        self.write(sim.GLOBAL,sim.pack(951230159,1626943385))
        self.write(sim.MIRROR-4,sim.pack(1626943385,951230159))
        self.watch(0x3497a90,self.observe)
        self.watch(0x3497ad3,self.observe)
        for start,trap,good,bad in list(ROUTES.values())[1:]:
            for exit_pc in (good,bad):
                self.watch(exit_pc-BASE,self.stop)
        self.hooks.append(self.uc.hook_add(U.UC_HOOK_INTR,self.interrupt))
        self.hooks.append(self.uc.hook_add(U.UC_HOOK_MEM_WRITE,self.wrote))

    def stop(self,u,pc,size,user):
        u.emu_stop()

    def wrote(self,u,kind,addr,width,value,user):
        if not sim.TOP-0x200000<=addr<sim.TOP:
            self.stores.append((addr,width,value&((1<<(width*8))-1)))

    def observe(self,u,addr,size,user):
        check(u.reg_read(X.UC_X86_REG_RDI)==self.private,"wrong random receiver")
        if addr==BASE+0x3497a90:
            self.before.append(self.state(self.private))
        else:
            self.draws.append(u.reg_read(X.UC_X86_REG_EAX))

    def interrupt(self,u,number,user):
        self.error = (number,u.reg_read(X.UC_X86_REG_RIP)-BASE)
        u.emu_stop()

    def run_case(self,kind,today,deadline,duration,cooldown,state,instant=False):
        entry,fault,yes,no = ROUTES[kind]
        expected = predict(today,deadline,duration,cooldown,state,instant and kind=="incoming")
        self.write(self.world+0xc0,sim.pack(today))
        self.write(self.action+0x38,sim.pack(deadline))
        for pc,x in ((DURATION,duration),(COOLDOWN,cooldown),(INSTANT,int(instant))):
            self.write(BASE+pc,sim.pack(x))
        self.write(self.private,sim.pack(*state,2,21,231))
        u = self.uc
        self.stores,self.before,self.draws,self.error = [],[],[],None
        u.context_restore(self.old)
        sp = sim.TOP-0x10000
        self.write(sp,bytes(0x80))
        if kind=="function":
            sp -= 8
            self.write(sp,sim.q(sim.STOP))
            u.reg_write(X.UC_X86_REG_RDI,self.subject)
            u.reg_write(X.UC_X86_REG_RSI,self.action)
        else:
            self.write(sp+(0x30 if kind=="incoming" else 0x28),sim.q(self.subject))
            u.reg_write(X.UC_X86_REG_R13,self.action)
            u.reg_write(X.UC_X86_REG_R14,BASE+INSTANT)
        u.reg_write(X.UC_X86_REG_RSP,sp)
        u.emu_start(BASE+entry,sim.STOP,count=500)
        pc = u.reg_read(X.UC_X86_REG_RIP)
        if expected["ready"] is None:
            check(self.error==(0,fault),"wrong exception",kind,self.error)
        else:
            check(not self.error and pc==(yes if expected["ready"] else no),
                  "decision branch",kind,hex(pc),expected)
            check(u.reg_read(X.UC_X86_REG_RSP)==sp+(8 if kind=="function" else 0),
                  "unexpected stack transition")
            if kind=="function":
                check(u.reg_read(X.UC_X86_REG_AL)==int(expected["ready"]),"wrong Boolean")
        take = expected["draw"] is not None
        check(self.before==([state] if take else []) and
              self.draws==([expected["draw"]] if take else []),"draw count")
        check(self.stores==([(self.private,4,expected["after"])] if take else []),
              "other public effects",self.stores)
        check(self.state(self.private)==(expected["after"],state[1]) and not self.imports,
              "private result")
        check(self.state(sim.GLOBAL)==(951230159,1626943385) and
              self.state(sim.MIRROR-4)==(1626943385,951230159) and
              self.state(self.controller+0x49c)==(4288916264,16777225),"stream interference")
        check((self.call(0x3497a50,self.private)&0x7fffffff)==expected["next_i31"],
              "wrong next word")
        return expected

def cadence(data):
    """Ordinary dispatcher once the daily call is ready. Callbacks are opaque."""
    p = expect(data,0x34343b2,"call qword ptr [rax + 0x50]")
    for off,slot,period,exit_pc in ((0x334,0x58,7,0x34343df),
                                   (0x338,0x60,30,0x3434409),
                                   (0x33c,0x68,360,0x3434433)):
        field = f"dword ptr [r15 + {off:#x}]"
        constant = "7" if period==7 else hex(period)
        p = expect(data,p,f"mov eax, {field}","lea ecx, [rax - 1]",f"mov {field}, ecx",
                   "cmp eax, 1",f"jg {exit_pc:#x}","mov rax, qword ptr [r15]","mov rdi, r15",
                   f"call qword ptr [rax + {slot:#x}]",f"mov {field}, {constant}")
        check(p==exit_pc,"dispatcher join")


def math_checks():
    defs = """
    (declare-const hours Int) (declare-const days Int) (declare-const r Int)
    (declare-const a Int) (declare-const b Int) (declare-const x Int)
    (assert (and (<= (- 2147483648) hours) (< hours 2147483648)
                 (<= 0 a) (< a 2147483648) (<= 0 b) (< b 2147483648)))
    (define-fun q () Int (div (* hours 715827883) 17179869184))
    (define-fun remaining () Int (ite (< hours 0) (- (div (- hours) 24)) (div hours 24)))
    (define-fun small () Int (ite (<= a b) a b))
    (define-fun big () Int (ite (<= a b) b a))
    (define-fun within () Bool (and (<= small remaining) (< remaining big)))
    """
    solver = fp.Solver()
    result = {}
    def prove(key,bad,expected="unsat"):
        script = "(reset) (set-logic QF_LIA) "+defs+" (assert "+bad+") (check-sat)"
        outcome = solver.run(solver.ctx,script.encode()).decode().strip()
        check(outcome==expected,"offer proof",key,outcome)
        result[key] = outcome
    try:
        prove("date_truncation","(distinct remaining (+ q (ite (< hours 0) 1 0)))")
        prove("different_decisions_iff","(xor within (xor (< remaining a) (< remaining b)))")
        prove("observed_pair","(and (= a 129) (= b 130) "
              "(xor within (and (<= 3096 hours) (< hours 3120))))")
        prove("one_ordinary_day","(and (= a 129) (= b 130) (= hours (* 24 days)) "
              "(xor within (= days 129)))")
        prove("weekly_window","(and (= a 97) (= b 170) (= hours (* 24 days)) "
              "(xor within (and (<= 97 days) (<= days 169))))")
        prove("strict_equality_control","(and (= hours 3096) (= a 129) "
              "(xor (< remaining a) (<= remaining a)))","sat")
        prove("countdown_induction","(and (<= 1 x) (<= x days) "
              "(or (< (ite (> x 1) (- x 1) days) 1) (> (ite (> x 1) (- x 1) days) days)))")
        prove("initial_zero_callback","(and (= x 0) (<= x 1) (distinct (- x 1) 0))","sat")
    finally:
        solver.close()
    return result


def exercise(g):
    day,deadline = DATE,DATE+129*24
    end,first = DATE+180*24,DATE+7*24
    exact = (180,7)
    rows = {
        "controller_a":(day,deadline,*exact,STATE_A),
        "controller_b":(day,deadline,*exact,STATE_B),
        "week_a":(WEEK_DATE,WEEK_DATE+129*24,*exact,WEEK_A),
        "week_b":(WEEK_DATE,WEEK_DATE+129*24,*exact,WEEK_B),
        "below":(day,deadline-1,*exact,STATE_A),
        "above":(day,deadline+24,*exact,STATE_B),
        "last_hour":(day,deadline+23,*exact,STATE_B),
        "not_yet":(first-1,end,*exact,STATE_A),
        "first_hour":(first,end,*exact,STATE_A),
        "deadline":(end,end,*exact,STATE_B),
        "past":(end+1,end,*exact,STATE_A),
        "private_wrap":(day,day+24,*exact,(MASK,STATE_A[1])),
        "zero_roll":(day,day+23,*exact,(1554016238,1587985055)),
        "negative_duration":(day,day+24,-2,-4,STATE_A),
        "zero_duration":(day,day+24,0,-1,STATE_A),
        "wrapped_diff":(-(1<<31),0,0x10000000,0,STATE_A),
        "instant":(day,deadline,*exact,STATE_A,True),
    }
    checked = {}
    for name,args in rows.items():
        outputs = [g.run_case(k,*args) for k in ROUTES]
        if name=="instant":
            check(outputs[0]==outputs[2] and outputs[1]["ready"] and
                  outputs[1]["draw"] is None,"outer gate")
        else:
            check(outputs[0]==outputs[1]==outputs[2],"different inline result",name)
        checked[name] = dict(inputs=args,result=outputs[0])
        if name=="instant":
            checked[name]["incoming"] = outputs[1]
    check(checked["controller_a"]["result"]["remainder"]==129 and
          checked["controller_b"]["result"]["remainder"]==130 and
          checked["controller_a"]["result"]["ready"] is False and
          checked["controller_b"]["result"]["ready"] is True,"response threshold")
    check(checked["zero_roll"]["result"]["draw"]==0 and
          checked["wrapped_diff"]["result"]["remaining"]==-89478485 and
          checked["private_wrap"]["result"]["after"]==0,"rare paths")
    check(separating_days(STATE_A,STATE_B)==[129,129] and
          separating_days(WEEK_A,WEEK_B)==[97,169] and
          [checked["week_"+key]["result"]["ready"] for key in ("a","b")]==[False,True],
          "second private pair")
    return checked


def verify(stock,v9,candidate, *, v11=False):
    inputs = stock,v9,candidate
    hashes = [od.digest(d) for d in inputs]
    check(hashes==[rc.patch.SHA,od.V9,od.candidate_hash(v11)],"wrong images")
    for j,image in enumerate(inputs):
        bindings(image)
        cadence(image)
        rc.derive_word(image,0x3497a90,True,True)
        with Minister(image) as g:
            observed = exercise(g)
        if not j:
            original = observed
        else:
            check(original==observed,"country response timing")
    doc = dict(images=hashes,proof=math_checks(),cases=original,routes=list(ROUTES),
               scope="Only the timing comparison, entered with valid controller, proposal, "
                     "clock and independent streams. Instant bypass only at incoming. The "
                     "controlled dates and rules need not be script-reachable. No proof of "
                     "unobserved callback results or acceptance scores.")
    return json.loads(json.dumps(doc))


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
