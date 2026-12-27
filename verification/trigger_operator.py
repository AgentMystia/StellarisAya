"""Fold the consecutive signed threshold and equality checks in the original script evaluator."""
from bisect import bisect_right
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack, unpack_from

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

from benchmarks.guarded_years import J
from patcher import ORIGINAL, build, unwind
from . import trigger_flow
from .register_machine import (Arena, DIS, State, code_at, compare, conjunction as both, inv,
                               mismatches, smt, walk, word)
from .root_flow import require, take


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT/"benchmarks/trigger-operator-plan.zh-CN.md"
HISTORY = ROOT/"evidence/register-traffic.json"
CERT = ROOT/"evidence/trigger-operator.json"
A_PATH = Path("../../bootstrap/stellaris")
J_PATH = Path("../build/static-recompile/candidates/v29cb/stellaris")
ENTRY,END = 0x2d7dbb0,0x2d7dcbc
START,BRANCH,LOW,LOW_JOIN = 0x2d7dc18,0x2d7dc1e,0x2d7dc20,0x2d7dc23
HIGH,HIGH_JOIN = 0x2d7dc47,0x2d7dc4d
OLD = bytes.fromhex("81feca030000 7f27")
FOLD = bytes.fromhex("81fecb030000 7d2d")
MUTANTS = {"threshold":(OLD[:6]+FOLD[6:],970),"condition":(FOLD[:6]+OLD[6:7]+FOLD[7:],971),
           "flags":(OLD[:7]+FOLD[7:],971)}
WATCH = set(range(START,LOW_JOIN+2))|set(range(HIGH,HIGH_JOIN+2))


def edited(data,payload=FOLD):
    require(data[START:LOW]==OLD and len(payload)==len(OLD),"unknown signed test")
    return data[:START]+payload+data[LOW:]


class Frame(State):
    def copy(self):
        return Frame(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jg":
            return both(inv(self.flags["zf"]),super().condition("jge"))
        return super().condition(op)


def algebra(data):
    with Arena() as a:
        before = State.entry()
        s = before.reg("esi")
        low = f"(bvslt {s} {word(971,32)})"
        def expected(k):
            return State(before.gpr,compare(s,word(k,32),32))
        targets = {LOW_JOIN:(low,expected(1)),HIGH_JOIN:(inv(low),expected(971))}
        for label,payload in (("stock",OLD),("fold",FOLD),*((k,v[0]) for k,v in MUTANTS.items())):
            # Only the two original register-only blocks are needed.
            code = code_at(data,(LOW,LOW_JOIN),(HIGH,HIGH_JOIN))
            code.update({op.address:op for op in DIS.disasm(payload,START)})
            paths = walk(a,code,START,set(targets),Frame(before.gpr,before.flags))
            wrong = mismatches(paths,targets)
            if label in MUTANTS:
                a.check(label,both(f"(= {s} {word(MUTANTS[label][1],32)})",wrong),"sat")
            else:
                a.check(label,wrong)
        a.check("temporary_flags",both(f"(= {s} {word(970,32)})",inv(expected(970).equals(expected(971)))),"sat")
        return a.answers


def ranges(elf,data):
    table = unwind.index(elf)
    base,info = unwind._info(elf)
    pos = bisect_right(table,(START,1<<48))-1
    start,slot = table[pos]
    frame = info._parse_entry_at(slot-base)
    require(start==frame["initial_location"]==ENTRY and start+frame["address_range"]==END,"operator frame")
    rules = [unwind._state(frame,pc) for pc in sorted(WATCH)]
    require(all(x==rules[0] for x in rules) and rules[0][0]==16,"different recovery state")
    calls = {}
    for op in DIS.disasm(data[ENTRY:END],ENTRY):
        if op.mnemonic=="call":
            pad = trigger_flow.landing(data,frame,op.address+op.size-1)
            require(pad not in WATCH,"exception entry",op.address)
            calls[hex(op.address)] = hex(pad) if pad is not None else None
    return dict(cfa=rules[0][0],saved={str(k):v for k,v in rules[0][1].items()},
                cleanup=calls,lsda=frame.lsda_pointer)


def incoming(elf,data,expected):
    """Inspect every candidate long branch in every RX segment, even unaligned."""
    long,short,embedded = [],[],[]
    for segment in elf.iter_segments():
        if segment["p_type"]!="PT_LOAD" or not segment["p_flags"]&1:
            continue
        region = segment.data()
        base = segment["p_vaddr"]
        for op in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]|\xc7\xf8",region):
            i = op.end()
            if i+4<=len(region):
                dst = base+i+4+unpack_from("<i",region,i)[0]
                if dst in WATCH:
                    long.append([hex(base+op.start()),hex(dst)])
    require(not long,"unexpected rel32",long)
    code = code_at(data,(ENTRY,END))
    for pc in range(min(WATCH)-129,max(WATCH)+127):
        opcode = data[pc]
        if opcode!=0xeb and not (0x70<=opcode<=0x7f or 0xe0<=opcode<=0xe3):
            continue
        target = pc+2+unpack_from("<b",data,pc+1)[0]
        if target not in WATCH:
            continue
        if pc not in code:
            require(any(op.address<pc<op.address+op.size for op in code.values()),
                    "unresolved rel8",hex(pc),hex(target))
            embedded.append([hex(pc),hex(target)])
            continue
        op = code[pc]
        require(op.size==2 and op.group(CS_GRP_JUMP) and op.operands[0].imm==target,"short edge")
        short.append((pc,target))
    require(short==[(BRANCH,expected)],"unexpected direct edge",short)
    # The instruction immediately before the second CMP is a tail transfer.
    tail = code[HIGH-2]
    require(tail.mnemonic=="jmp" and tail.op_str=="rax" and tail.address+tail.size==HIGH,"fallthrough")
    for section in elf.iter_sections():
        if section["sh_type"]=="SHT_RELA":
            require(not any(slot in WATCH or addend in WATCH for slot,_,addend in
                            iter_unpack("<QQq",section.data())),"relocation in dispatcher")
        if section["sh_type"] in ("SHT_DYNSYM","SHT_SYMTAB"):
            require(not any(s["st_value"] in WATCH for s in section.iter_symbols()),"alternate symbol")
    return dict(rel32=long,rel8=[[hex(a),hex(b)] for a,b in short],embedded=embedded,fallthrough=False)


def inspect(data,fold):
    elf = ELFFile(BytesIO(data))
    offset, = elf.address_offsets(ENTRY,END-ENTRY)
    require(offset==ENTRY and data[START:LOW]==(FOLD if fold else OLD),"uncertified code")
    require(take(DIS,data,LOW,"cmp esi, 1")==LOW_JOIN and
            take(DIS,data,HIGH,"cmp esi, 0x3cb","je 0x2d7dc77")==HIGH_JOIN+2,"join points")
    full = code_at(data,(ENTRY,END))
    middle = full[LOW]
    require(middle.operands[0].type==X86_OP_REG and middle.operands[1].type==X86_OP_IMM
            and middle.address==full[BRANCH].address+full[BRANCH].size,"low path before next flags")
    visible = [(pc,bytes(i.bytes).hex()) for pc,i in full.items()
               if i.group(CS_GRP_CALL) or i.mnemonic in ("pop","push","ret") or
               any(x.type==X86_OP_MEM for x in i.operands)]
    return dict(image=build.digest(data),fragment=build.digest(data[ENTRY:END]),
                incoming=incoming(elf,data,HIGH_JOIN if fold else HIGH),frame=ranges(elf,data),
                visible_count=len(visible),visible=build.digest(json.dumps(visible).encode()))


def annual():
    previous = json.loads(HISTORY.read_bytes())
    out = {}
    for row,total in zip(previous["profiles"],(2318,3351),strict=True):
        folder = Path("../build/static-recompile/live")/row["tag"]
        path = folder/"whole.tsv"
        require(row["image"]==ORIGINAL and build.digest(path.read_bytes())==row["trace"],"trace identity")
        window = json.loads((folder/"profile.json").read_bytes())
        counts = Counter()
        with path.open() as stream:
            pid = int(next(stream).split()[2])
            for line in stream:
                if line.startswith("#"):
                    continue
                stamp,tid,module,offset = line.rstrip().split("\t")
                if module=="main" and int(tid)==pid and window["start_ns"]<=int(stamp)<window["stop_ns"]:
                    counts[int(offset,16)] += 1
        digest = build.digest(json.dumps(counts,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode())
        require(digest==row["file_pc"],"different annual PC count")
        here = {p:n for p,n in sorted(counts.items()) if ENTRY<=p<END}
        require(sum(here.values())==total,"unexpected parent samples")
        out[row["date"]] = dict(parent=total,main=row["split"]["main"],
              branch=here.get(BRANCH,0),high_cmp=here.get(HIGH,0),
              high_path=sum(v for p,v in here.items() if HIGH<=p<0x2d7dc67 or 0x2d7dc77<=p<0x2d7dc87),
              pc={hex(p):v for p,v in here.items()})
    return out
