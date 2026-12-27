"""Delay resource unrolling until a real 31-element failed prefix."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import unicorn as uc
from patcher import build,ORIGINAL
from . import resource_signed as signed,resource_gate as gate,blocks
from .capacity_order_paths import Prefix
from .countdown import add,sub
from .page_scan_paths import eq,less,mask,same_page
from .register_machine import Arena,State,code_at,compare,conjunction as both,disjunction as either,inv,mismatches,walk,word,smt
from .root_flow import require,take


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT/"benchmarks/resource-prefix-plan.zh-CN.md"
CERT = ROOT/"evidence/resource-prefix.json"
BASE = ROOT/"evidence/resource-signed.json"
STOCK = Path("../../bootstrap/stellaris")
W16 = Path("../build/aya-equivalence/page-scan1/W16/stellaris")
PAD,HEAD,END,TARGET = gate.PAD,gate.HEAD,gate.END,gate.TARGET
RELAY = 0xde1afe
PREFIX = bytes.fromhex("eb0a 83ff7b 7723 4839f9 745c")
EMPTY = bytes.fromhex("eb48")+gate.near(RELAY)


def fixture(blob,*,signal=False):
    base = signed.fixture(blob,16,signal=signal)
    elf = ELFFile(BytesIO(base))
    data = bytearray(base)
    for addr,old,new in ((PAD,signed.selection()[:12],PREFIX),(RELAY-2,bytes.fromhex("754e e9f2020000"),EMPTY)):
        pos, = elf.address_offsets(addr,len(old))
        require(base[pos:pos+len(old)]==old and len(old)==len(new),"wrong original",hex(addr))
        data[pos:pos+len(old)] = new
    return bytes(data)


class Gate(Prefix):
    def copy(self):
        return Gate(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        return inv(super().condition("jbe")) if op=="ja" else super().condition(op)

    def execute(self,a,op):
        if op.mnemonic=="cmp" and op.op_str=="cl, dil":
            self.flags = compare(smt.extract(self.reg("rcx"),8),smt.extract(self.reg("rdi"),8),8)
        else:
            super().execute(a,op)


def symbolic(raw,image):
    code = code_at(image,(PAD,END),(RELAY,RELAY+5))
    require(take(signed.DIS,image,PAD,"jmp 0xde1ae0",
                 "cmp edi, 0x7b","ja 0xde1afe","cmp rcx, rdi","je 0xde1b3c")==HEAD,"prefix")
    require(image[HEAD:END]==signed.selection()[12:] and code[RELAY].operands[0].imm==TARGET,"wrong body")
    p,e,b = "rdi","rcx","rsi"
    zero,four,limit = word(0),word(4),word(124)
    q = add(p,four)
    domain = both(less(p,e),inv(less(word(4*(2**31-1)),e)),eq(mask(p,3),zero),eq(mask(e,3),zero))
    direct = f"(bvsgt {smt.extract(e,8)} {smt.extract(q,8)})"
    external = both(inv(direct),inv(less(mask(q,0xffffffff),limit)))
    def state(flags):
        return Gate(State.entry().gpr|{p:q},flags)
    with Arena() as a:
        paths = walk(a,code,HEAD+5,{HEAD,gate.MISS,TARGET},Gate(State.entry().gpr,{}))
        def cases(out,flags):
            return {TARGET:(out,state({})),gate.MISS:(both(inv(out),eq(q,e)),state(compare(e,q))),
                    HEAD:(both(inv(out),inv(eq(q,e))),state(flags))}
        a.check("initial",both(domain,less(p,limit),mismatches(paths,cases(eq(q,limit),compare(e,q)))))
        a.check("resume",both(domain,mismatches(paths,cases(external,{}))))
        # After crossing a page, the first successful DWORD ends at offset
        # 0..3. Within 64 failed reads q.low8 must again equal 124. At that
        # point no permitted e.low8 is greater in signed order.
        delta = add(mask(sub(sub(limit,p),four),255),four)
        stop = add(p,delta)
        a.check("bound",both(domain,either(less(delta,four),less(word(256),delta),inv(eq(mask(delta,3),zero)),
                  inv(eq(mask(stop,255),limit)),less(mask(stop,0xffffffff),limit),
                  f"(bvsgt {smt.extract(e,8)} {smt.extract(stop,8)})")))
        y = add(add(b,p),word(3))
        a.check("resident",both(less(mask(y,4095),four),less(zero,"r10"),inv(less(sub(delta,four),"r10")),
                                inv(same_page(y,add(y,"r10")))))
        for name,body in (("old",raw),("new",image)):
            empty = code_at(body,(RELAY-2,RELAY+5),(0xde1b46,0xde1b4c))
            state0 = Gate(State.entry().gpr,State.entry().flags)
            ends = {0xde1df5:("zf",state0),0xde1b4c:(inv("zf"),state0)}
            exits = walk(a,empty,RELAY-2,set(ends),state0)
            a.check(name+"_empty",mismatches(exits,ends))
        return a.answers


def signals(source):
    native = signed.native
    raw = STOCK.read_bytes()
    ends = {k:signed.countdown.original(raw,k)[2] for k in native.page.SITES}
    ends[gate.NAME] = RELAY+5
    header = native.SOURCE.read_text().partition("static void exercise(")[0]
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        probe = root/"probe.cpp"
        probe.write_text(header+Path(signed.__file__).with_suffix(".cpp").read_text())
        with patch.object(native,"SOURCE",probe):
            ref,_ = native.collect(root/"O",STOCK,ORIGINAL,ends)
            ctrl,_ = native.collect(root/"W",W16,build.digest(source),ends)
        path = root/"Q31"
        path.write_bytes(fixture((root/"W/check").read_bytes(),signal=True))
        path.chmod(0o500)
        words = subprocess.check_output([path],timeout=30)
        require(ctrl==ref==list(native.RECORD.iter_unpack(words)) and len(ref)==10800,"first fault")
        return dict(count=len(ref),digest=build.digest(words))


def audit():
    raw,source = STOCK.read_bytes(),W16.read_bytes()
    require(build.digest(raw)==ORIGINAL and build.digest(source)==gate.expected("W16"),"wrong source")
    image = fixture(source)
    _,spec,_ = signed.countdown.original(raw,gate.NAME)
    previous = json.loads(BASE.read_bytes())
    base = signed.fixture(source,16)
    require(signed.proof.finish(base)==previous["checks"]["J16"]["tail"] and
            signed.control_flow(raw,source,base,spec,16)==previous["checks"]["J16"]["origin"],"J16 proof")
    checks = symbolic(raw,image)
    stats = gate.examples(raw,image,spec)
    g = signed.machines(image)[0]
    visits = {}
    def observe(vm,pc,size,log):
        log.append(pc-blocks.B)
    events = []
    for pc in (HEAD,TARGET):
        g.uc.hook_add(uc.UC_HOOK_CODE,observe,events,begin=blocks.B+pc,end=blocks.B+pc)
    _,match,other = gate.cases.values(spec)
    for n in (1,4,15,16,30,31,32,33,108,211,212,213,337):
        for i in sorted({-1,0,min(n-1,30),min(n-1,31)}):
            data = bytearray(other*n)
            if i>=0:
                data[4*i:4*i+4] = match
            events.clear()
            x = gate.cases.observation(g,gate.NAME,spec,blocks.HEAP+8192,bytes(data),0,4*n)
            heads,entries = events.count(HEAD),events.count(TARGET)
            require((heads,entries)==(min(31,n if i<0 else i+1),int(n>=31 and (i<0 or i>=31)))
                    and x[0]==(gate.HIT if i>=0 else gate.MISS),"prefix changed",n,i,events)
            visits[f"{n}/{i}"] = [heads,entries]
    return dict(source=build.digest(Path(__file__).read_bytes()),plan=build.digest(PLAN.read_bytes()),
                symbolic=checks,examples=stats,visits=visits,native=signals(source))


if __name__=="__main__":
    print(json.dumps(audit(),indent=1))
