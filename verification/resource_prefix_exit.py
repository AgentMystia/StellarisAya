"""Untimed falsification of an exhaustion-first route for the one-item mixed case."""
import json
from pathlib import Path
from random import Random
from struct import pack
import unicorn as uc
from unittest import TestCase

from . import resource_prefix as trial,serial_vectors
from .register_machine import Arena,State,code_at,compare,conjunction,inv,mismatches,walk,word
from .page_scan_paths import eq,less
from .countdown import add
from .root_flow import require


blocks,gate = trial.blocks,trial.gate
HEAD,PAD,SPLIT,TARGET = trial.HEAD,trial.PAD,gate.SPLIT,trial.TARGET
ROOT = trial.ROOT
SOURCE = ROOT/"benchmarks/resource-prefix.json"
CERT = ROOT/"evidence/resource-prefix-exit.json"


def local(q31,raw):
    # Skip one unused byte after the initial jump. At every successful
    # nonterminal miss, compare the complete cursor with 123; on a local
    # continuation restore all original CMP flags before the next read.
    data = bytearray(q31)
    data[PAD:HEAD] = bytes.fromhex("eb0a 90 4883ff7b 7721 4839f9")
    data[SPLIT:trial.END] = raw[SPLIT:trial.END]
    data[HEAD+13] = (PAD+3-HEAD-14)&255
    return bytes(data)


def prove(data):
    regs = State.entry().gpr
    q,e = add("rdi",word(4)),"rcx"
    more = inv(eq(q,e))
    short = less(q,word(124))
    def state(flags):
        return trial.Gate(regs|dict(rdi=q),flags)
    cases = {gate.MISS:(inv(more),state(compare(e,q))),HEAD:(conjunction(more,short),state(compare(e,q))),
             TARGET:(conjunction(more,inv(short)),state({}))}
    code = code_at(data,(PAD,trial.END),(trial.RELAY,trial.RELAY+5))
    with Arena() as a:
        paths = walk(a,code,HEAD+5,set(cases),trial.Gate(regs,{}))
        a.check("next",mismatches(paths,cases))
        return a.answers


def observations(trial_images,spec):
    result = {}
    for label,blob in trial_images.items():
        g = trial.signed.machines(blob)[0]
        g.uc.mem_map(blocks.B+0x3af7000,4096,uc.UC_PROT_READ)
        g.enter = blocks.B+trial.signed.BEGIN
        g.exits = [blocks.B+pc for pc in (gate.HIT,0xde1b4c,0xde1df5)]
        g.uc.ctl_set_exits(g.exits)
        log = []
        def count(vm,pc,size,context):
            log.append(pc-blocks.B)
        g.uc.hook_add(uc.UC_HOOK_CODE,count)
        rows = result[label] = {}
        value,match,other = gate.cases.values(spec)
        for n in (-2147483648,-1,0,1,2,3,4,5,7,15,16,29,30,31,32,33,64,65,108,211,212,213,337):
            for constant in (0,1):
                for i in sorted({-1,0,min(30,n-1),min(31,n-1),n-1} if n>0 else {-1}):
                    addr = blocks.END-4096
                    data = bytearray(other*max(1,n))
                    if i>=0:
                        data[4*i:4*i+4] = match
                    regs = blocks.registers(Random(27144646+n))
                    regs.update(rdx=blocks.HEAP,rbp=value)
                    g.uc.mem_write(blocks.HEAP+0x10,pack("<QIi",addr,0,n))
                    g.uc.mem_write(blocks.B+0x3af75e0,blocks.q(constant))
                    log.clear()
                    row = serial_vectors.run(g,regs,addr,bytes(data))
                    key = (n,i,constant)
                    if label!="O":
                        require(row==result["O"][key][0],"changed caller",key)
                    body = log[log.index(HEAD):] if HEAD in log else []
                    if gate.MISS in body:
                        body = body[:body.index(gate.MISS)]
                    if label=="E31" and n==1:
                        require(body==result["O"][key][1],"different singleton PC trace")
                    rows[key] = (row,body,log.count(TARGET))
    selected = {}
    for n in (1,2,3,4,5,7,15,16,30,31,32,33,108,211,212,213,337):
        item = selected[str(n)] = {}
        for label,i in (("first",0),("miss",-1),("last",n-1)):
            item[label] = [[len(cases[n,i,0][1]),cases[n,i,0][2]] for cases in result.values()]
    return len(result["O"]),selected


def audit():
    raw = trial.STOCK.read_bytes()
    q = trial.fixture(trial.W16.read_bytes())
    test = local(q,raw)
    require(trial.build.digest(raw)==trial.ORIGINAL,"source")
    _,spec,_ = trial.signed.countdown.original(raw,gate.NAME)
    count,table = observations(dict(O=raw,Q31=q,E31=test),spec)
    timers = json.loads(SOURCE.read_bytes())
    i = timers["cases"].index("resource/mixed/1")
    calls,_,hits = timers["answers"][i]
    require((calls,hits)==(33792,17028),"different corpus")
    delta = (calls-hits)*(table["1"]["miss"][1][0]-table["1"]["miss"][2][0])
    return dict(source=trial.build.digest(Path(__file__).read_bytes()),times=trial.build.digest(SOURCE.read_bytes()),
                proof=prove(test),observations=count,examples=gate.examples(raw,test,spec),
                singleton=dict(calls=calls,hits=hits,misses=calls-hits,fewer=delta),traces=table)


class Exhaustion(TestCase):
    def test_tradeoff(self):
        row = json.loads(CERT.read_bytes())
        self.assertEqual(row["source"],trial.build.digest(Path(__file__).read_bytes()))
        self.assertEqual(row["times"],trial.build.digest(SOURCE.read_bytes()))
        self.assertEqual(row["singleton"]["fewer"],67056)
        for n in (1,2,3,4,15,30):
            old,q,e = row["traces"][str(n)]["miss"]
            self.assertEqual(e[0]-q[0],3*(n-1)-4)
            self.assertEqual(e[0]-old[0],3*(n-1))


if __name__=="__main__":
    print(json.dumps(audit(),indent=1))
