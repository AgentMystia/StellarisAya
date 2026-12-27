"""Fresh dispatcher, arbitrary helper entry, empty-count and recursive-branch checks."""
from types import SimpleNamespace
from . import capacity_terminal as trial
from .capacity_order_paths import Prefix, decode
from .countdown import add, sub, memory
from .page_scan_paths import eq, less, mask, same_page
from .register_machine import (Arena, State, compare, conjunction as both, disjunction as either,
                               inv, mismatches, smt, walk, word)
from .root_flow import require


ZERO,FOUR = word(0),word(4)


class Gate(Prefix):
    def copy(self):
        return Gate(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jle":
            return inv(super().condition("jg"))
        return super().condition(op)

    def execute(self,a,op):
        if op.mnemonic=="lea" and op.bytes==bytes.fromhex("488d048500000000"):
            self.put(a,"rax",f"(bvmul {self.reg('rax')} {FOUR})")
        elif op.mnemonic=="test" and op.op_str=="dh, dh":
            self.flags = compare(smt.extract(self.reg("rdx"),8,8),word(0,8),8)
            del self.flags["af"]
        else:
            super().execute(a,op)


def code_at(data, ranges, *, raw=False):
    code = {}
    bias = 0 if raw else trial.cap.ORIGIN
    for start,end in ranges:
        decode(code,data[start-bias:end-bias],start)
    for addr,op in code.items():
        if op.mnemonic=="nop" or (op.mnemonic=="xchg" and op.op_str=="ax, ax"):
            code[addr] = SimpleNamespace(mnemonic="nop",operands=(),prefix=(),address=addr,size=op.size)
    return code


def gate(page,part,name):
    s = trial.cap.SITES[name]
    h,relay,stop = s.head,trial.RELAY[name],trial.DONE[name]
    code = code_at(page,((h,h+(22 if name=="de" else 24)),(relay,relay+5)))
    load = code[h]
    require(memory(load) and load.size==7 and load.op_str==f"dword ptr [{s.base} + {s.cur}], {s.key:#x}",
            "first read")
    e,p,b = s.end,s.cur,s.base
    q = add(p,FOUR)
    fetched = eq("fetched",word(s.key,32))
    def frame(cursor,limit=e,flags=None):
        return Gate(State.entry().gpr|{p:cursor,e:limit},flags or {})
    def regular():
        return both(less(p,e),inv(less(word(4*(2**31-1)),e)),eq(mask(e,3),ZERO),eq(mask(p,3),ZERO))
    signed = f"(bvsgt {smt.extract(e,8)} {smt.extract(q,8)})"
    large = inv(eq(mask(e,0xff00),ZERO))
    direct = both(inv(large),less(q,e)) if name=="last" else signed
    into = large if name=="last" else both(inv(direct),less(q,e))
    status = compare(e,q) if name=="last" else compare(smt.extract(e,8),smt.extract(q,8),8)
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        expected = {
            s.hit:(fetched,frame(p,e,compare(ZERO,ZERO))),
            h:(both(inv(fetched),direct),frame(q,e,status)),
            stop:(both(inv(fetched),inv(into),eq(q,e)),frame(q,e,compare(e,q))),
            s.dest:(both(inv(fetched),into),frame(q))}
        before = frame(p,e,compare("fetched",word(s.key,32),32))
        paths = walk(a,code,h+load.size,set(expected),before)
        a.check("dispatch",both(regular(),mismatches(paths,expected)))
        expected[h] = expected[h][0],frame(q,e,compare(e,q))
        a.check("initial_flags",both(regular(),less(p,word(124)),mismatches(paths,expected)))
        a.check("short_exhaustion",both(regular(),eq(q,e),less(e,word(128)),into))
        if name=="last":
            a.check("full_flags",both(regular(),mismatches(paths,expected)))
            a.check("short_table",both(regular(),less(e,word(256)),into))
            a.check("all_hot",both(regular(),inv(less(e,word(256))),less(e,word(65536)),inv(into)))
        else:
            a.check("initial_loop",both(regular(),less(p,word(124)),direct,inv(less(q,word(124)))))
            a.check("equal_low",both(regular(),less(q,e),eq(mask(e,255),mask(q,255)),inv(into)))
        # The helpers and the bounded resumption proof are unchanged from C16.
        # Recheck arbitrary helper entry without assuming the signed dispatcher.
        helper = {}
        decode(helper,part,s.dest)
        reads = [pc for pc,op in helper.items() if memory(op)]
        require(len(reads)==17,"width")
        x = sub(add(b,q),word(1))
        full = both(inv(less(sub(e,q),word(64))),same_page(x,add(x,word(64))))
        one = same_page(x,add(x,FOUR))
        cases = {
            s.miss:(eq(q,e),frame(q,e,compare(e,q))),
            h:(both(less(q,e),inv(one)),frame(q,e,compare(e,q))),
            reads[0]:(full,frame(add(x,word(64)),sub(sub(e,q),word(64)))),
            reads[-1]:(both(less(q,e),one,inv(full)),frame(add(x,FOUR),sub(e,q)))}
        entry = walk(a,helper,s.dest,set(cases),frame(q))
        a.check("arbitrary_entry",both(regular(),mismatches(entry,cases)))
        return a.answers


def surroundings(raw,page):
    positive = 0x14e7abb
    with Arena() as a:
        def state(update=None,flags=None):
            return Gate(State.entry().gpr|(update or {}),State.entry().flags if flags is None else flags)
        status = compare(ZERO,ZERO)
        del status["af"]
        for original in (True,False):
            label,source = ("original",raw) if original else ("trial",page)
            def fragment(*ranges):
                return code_at(source,ranges,raw=original)
            dd = fragment((positive,0x14e7ae0),(0x14e7af4 if original else trial.DD_EMPTY-3,trial.DD_EMPTY))
            for empty in (True,False):
                pc = (0x14e7af4 if original else trial.DD_ZERO) if empty else positive
                target = trial.DD_EMPTY if empty else 0x14e7ae0
                regs = dict(r12=word(0x29f16b11c6d1e109),r8=word(0xb504f333),r15=ZERO)
                if not empty:
                    regs.update(rax=f"(bvshl rax {word(2)})",rdx=ZERO)
                cases = {dest:("true" if dest==target else "false",state(regs,status))
                         for dest in (trial.DD_EMPTY,0x14e7ae0)}
                count = smt.extract("rax",32)
                positive_count = f"(bvsgt {count} {word(0,32)})"
                tested = compare(count,word(0,32),32)
                del tested["af"]
                paths = walk(a,dd,pc,set(cases),state(flags=tested))
                domain = inv(positive_count) if empty else positive_count
                a.check(label+("_empty" if empty else "_positive"),both(domain,mismatches(paths,cases)))

            # Compare the *same* ADD followed by equivalent continuations.
            # The zero path starts at the identical XOR, and the conditional
            # edge observes only the ZF defined by that ADD.
            start = trial.cap.MISS_DE if original else trial.DE_ZERO
            sum_pc = trial.cap.JOIN_DE if original else trial.DE_ADD
            blocks = [(start,trial.DE_CALL)]
            if not original:
                blocks.extend(((0x14e7cd7,0x14e7cdf),(0x14e7c3a,0x14e7c40)))
            de = fragment(*blocks)
            require(de[start].op_str=="ebp, ebp" and de[start].mnemonic=="xor" and
                    de[sum_pc].op_str=="rbp, r15" and de[sum_pc].mnemonic=="add"
                    and de[sum_pc+3].mnemonic=="je" and de[sum_pc+3].operands[0].imm==trial.DE_SKIP,
                    "changed sum or zero continuation")
            for pc in ([start] if original else [start,0x14e7c3c]):
                routes = walk(a,de,pc,{sum_pc},state())
                a.check(label+"_zero_"+hex(pc),mismatches(routes,{sum_pc:("true",state(dict(rbp=ZERO),status))}))
            nonzero = walk(a,de,sum_pc+5,{trial.DE_CALL},state())
            a.check(label+"_arguments",mismatches(nonzero,{
                trial.DE_CALL:("true",state(dict(rsi=ZERO,rdx=ZERO,rcx=ZERO),status))}))
            if not original:
                stale = walk(a,de,0x14e7c3a,{0x14e7c40},state())
                a.check("stale_slot",mismatches(stale,{0x14e7c40:("true",state())}))

            zero = 0x14e7f04 if original else trial.LAST_ZERO
            last = fragment((zero,zero+4))
            a.check(label+"_zero_value",mismatches(walk(a,last,zero,{0x14e7f66},state()),
                {0x14e7f66:("true",state(dict(rax=ZERO),status))}))
            same = fragment((0x14e7b6c,0x14e7b75),(0x14e7f53,0x14e7f61 if original else 0x14e7f58))
            flags = compare("rax",ZERO)
            del flags["af"]
            ends = {0x14e7b75:(inv(eq("rax",ZERO)),state(flags=flags)),
                    0x14e7e1e:(eq("rax",ZERO),state(flags=flags))}
            a.check(label+"_negative",mismatches(walk(a,same,0x14e7f53,set(ends),state()),ends))
        return a.answers
