"""Two isolated 0x179 dispatchers sharing the original zero case and a compact clamp."""
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
from . import capacity_order as cap
from .capacity_order_paths import Prefix
from .capacity_terminal_paths import code_at
from .countdown import add
from .page_scan_paths import eq, less, mask
from .register_machine import Arena, State, compare, conjunction as both, inv, mismatches, smt, walk, word
from .root_flow import require


START,STOP = 0x14e7ed1,0x14e7f68
ZERO,AMOUNT,RELAY,TAIL = 0x14e7f04,0x14e7f2b,0x14e7f3a,0x14e7f61
SITE = cap.SITES["last"]
KEYS = ("L16","P16")


class Path(Prefix):
    def copy(self):
        return Path(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jnp":
            return inv(self.flags["pf"])
        if op=="jl":
            return inv(eq(self.flags["sf"],self.flags["of"]))
        return super().condition(op)

    def execute(self,a,op):
        if op.mnemonic=="xchg" and op.bytes==b"\x92":
            x,y = self.reg("eax"),self.reg("edx")
            self.put(a,"eax",y)
            self.put(a,"edx",x)
        else:
            super().execute(a,op)


def fragment(raw,key):
    require(key in KEYS,"layout")
    h = SITE.head
    a = h+13
    if key=="L16":
        dispatch = SITE.low+cap.rel(a+3,h,0x7f)+cap.rel(a+5,TAIL)
    else:
        dispatch = raw[a:a+3]+cap.rel(a+3,h,0x7b)+cap.rel(a+5,RELAY,0x75)
    clamp = (bytes.fromhex("baa0860100 4839d0")+cap.rel(AMOUNT+8,SITE.miss,0x72)
             +cap.rel(AMOUNT+10,ZERO,0x7c)+b"\x92"+cap.rel(AMOUNT+13,SITE.miss))
    edits = {a:dispatch,AMOUNT:clamp,RELAY:cap.jump(RELAY,SITE.dest)}
    if key=="L16":
        edits[TAIL] = raw[a:a+3]+cap.rel(TAIL+3,RELAY,0x75)
    page = cap.page(raw,edits)
    old = code_at(raw,((0x14e72b0,STOP),),raw=True)
    new = code_at(page,((0x14e72b0,STOP),))
    changed = {addr+i for addr,chunk in edits.items() for i in range(len(chunk))}
    def observed(code):
        return {pc:bytes(op.bytes) for pc,op in code.items() if op.mnemonic=="call" or
                (op.mnemonic not in ("nop","lea") and any(arg.type==X86_OP_MEM for arg in op.operands))}
    require(observed(old)==observed(new) and len(observed(old))==192,"changed memory operation")
    for group,program in (("old",old),("new",new)):
        for pc,op in program.items():
            if op.mnemonic=="nop" or not op.group(CS_GRP_JUMP) or op.operands[0].type!=X86_OP_IMM:
                continue
            dst = op.operands[0].imm
            if 0x14e72b0<=dst<STOP:
                require(dst in program,"non-instruction edge")
                require(dst not in changed or pc in changed,"unexpected entry",group,hex(pc),hex(dst))
    require(not any(pc in changed for pc in (*range(START,h+13),*range(ZERO,SITE.hit),*range(SITE.miss,STOP))),
            "changed caller or zero path")
    require(raw[0x14e7eec:0x14e7ef0]==bytes.fromhex("31c031ff") and
            raw[ZERO:ZERO+2]==b"\x31\xc0" and raw[SITE.miss:STOP]==b"\x31\xd2",
            "positive count initializes RAX and RDI, both exits clear EDX")
    return page


def gate(page,key):
    h,e,p = SITE.head,SITE.end,SITE.cur
    code = code_at(page,((h,ZERO),(RELAY,RELAY+5),(TAIL,SITE.miss)))
    q = add(p,word(4))
    z = word(0)
    regular = both(less(p,e),inv(less(word(4*(2**31-1)),e)),eq(mask(e,3),z),eq(mask(p,3),z))
    low = key=="L16"
    status = compare(smt.extract(e,8),smt.extract(q,8),8) if low else compare(e,q)
    direct = f"(bvsgt {smt.extract(e,8)} {smt.extract(q,8)})" if low else inv(status["pf"])
    def state(cursor,flags):
        return Path(State.entry().gpr|{p:cursor},flags)
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        hit = eq("fetched",word(SITE.key,32))
        ends = {
            SITE.hit:(hit,state(p,compare(z,z))),
            h:(both(inv(hit),direct,less(q,e)),state(q,status)),
            SITE.miss if low else ZERO:(both(inv(hit),eq(q,e)),state(q,compare(e,q))),
            SITE.dest:(both(inv(hit),inv(direct),less(q,e)),state(q,compare(e,q)))}
        before = state(p,compare("fetched",word(SITE.key,32),32))
        routes = walk(a,code,h+7,set(ends),before)
        a.check("dispatch",both(regular,mismatches(routes,ends)))
        ends[h] = ends[h][0],state(q,compare(e,q))
        domain = less(p,word(124)) if low else "true"
        a.check("first_touch",both(regular,domain,mismatches(routes,ends)))
        if low:
            a.check("initial_limit",both(regular,domain,direct,inv(less(q,word(124)))))
            a.check("low_equal",both(regular,less(q,e),eq(mask(q,255),mask(e,255)),direct))
        a.check("short",both(regular,less(e,word(128 if low else 16)),less(q,e),inv(direct)))
        return a.answers


def clamp(page,*,wrong=False):
    with Arena() as a:
        code = code_at(page,((AMOUNT,RELAY),(ZERO,SITE.hit),(SITE.miss,STOP)))
        incoming = Path(State.entry().gpr,State.entry().flags)
        routes = walk(a,code,AMOUNT,{STOP},incoming)
        bound,z = word(100000),word(0)
        expected = f"(ite (bvslt rax {z}) {z} (ite (bvugt rax {bound}) {bound} rax))"
        status = compare(z,z)
        del status["af"]
        model = State(State.entry().gpr|dict(rax=expected,rdx=z),status)
        a.check("clamp",mismatches(routes,{STOP:("true",model)}),"sat" if wrong else "unsat")
        return a.answers
