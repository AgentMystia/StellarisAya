"""Single-test tag-1 fallthrough. The former high CMP holds the tag-0 and tail split."""
from bisect import bisect_right
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack,unpack_from
from unittest.mock import patch

from capstone import CS_GRP_CALL
from capstone.x86_const import X86_OP_MEM
from elftools.elf.elffile import ELFFile

from patcher import build,unwind
from . import trigger_operator as operator
from .register_machine import (Arena,State,code_at,compare,conjunction as both,inv,mismatches,
                               smt,walk,word)
from .root_flow import require,take


PLAN = operator.PLAN.with_name("trigger-tag-plan.zh-CN.md")
CERT = operator.CERT.with_name("trigger-tag.json")
TAG,BOOL,ZERO,TAIL = 0x2d7dbc6,0x2d7dbce,0x2d7dbf0,0x2d7dc3d
UPPER = operator.HIGH
WATCH = operator.WATCH|set(range(TAG,BOOL))
ORIGINAL_TAG = bytes.fromhex("84c0 7426 3c01 756f")
FAST = bytes.fromhex("3c01 0f8579000000")
SPLIT = bytes.fromhex("77f4 84c0 eba3")
MUTANTS = {
    "equality":(FAST[:3]+b"\x84"+FAST[4:],SPLIT,1),
    "signed":(FAST,b"\x7f"+SPLIT[1:],255),
    "flags":(FAST,SPLIT[:2]+b"\x3c\x01"+SPLIT[4:],0)}


def edited(raw,guard=FAST,split=SPLIT):
    require(raw[TAG:BOOL]==ORIGINAL_TAG and raw[UPPER:operator.HIGH_JOIN]==bytes.fromhex("81fecb030000"),
            "unknown comparison")
    body = bytearray(operator.edited(raw))
    body[TAG:BOOL] = guard
    body[UPPER:operator.HIGH_JOIN] = split
    require(len(body)==len(raw),"changed size")
    return bytes(body)


class Frame(operator.Frame):
    def copy(self):
        return Frame(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="ja":
            return inv(super().condition("jbe"))
        return super().condition(op)

    def execute(self,a,op):
        al = smt.extract(self.reg("rax"),8)
        if op.mnemonic=="test" and op.op_str=="al, al":
            self.flags = compare(al,word(0,8),8)
            del self.flags["af"]
        elif op.mnemonic=="cmp" and op.op_str=="al, 1":
            self.flags = compare(al,word(1,8),8)
        else:
            super().execute(a,op)


def proof(stock,changed):
    entry = State.entry()
    al = smt.extract("rax",8)
    zero,one = word(0,8),word(1,8)
    eq = compare(al,one,8)
    test = compare(al,zero,8)
    del test["af"]
    exits = {
        ZERO:(f"(= {al} {zero})",State(entry.gpr,test)),
        BOOL:(f"(= {al} {one})",State(entry.gpr,eq)),
        TAIL:(f"(bvugt {al} {one})",State(entry.gpr,eq))}
    with Arena() as a:
        for name,guard,split in (("stock",stock[TAG:BOOL],None),
                ("fast",changed[TAG:BOOL],changed[UPPER:operator.HIGH_JOIN]),
                *((name,guard,split) for name,(guard,split,_) in MUTANTS.items())):
            code = {op.address:op for op in operator.DIS.disasm(guard,TAG)}
            if split:
                code.update({op.address:op for op in operator.DIS.disasm(split,UPPER)})
            routes = walk(a,code,TAG,set(exits),Frame(entry.gpr,entry.flags))
            bad = mismatches(routes,exits)
            if name in MUTANTS:
                a.check(name,both(f"(= {al} {word(MUTANTS[name][2],8)})",bad),"sat")
            else:
                a.check(name,bad)
        # Numeric entry cannot take the new tag helper, even for a code
        # absent in either of the observed annual profiles.
        code = code_at(changed,(operator.START,operator.LOW_JOIN))
        esi = smt.extract("rsi",32)
        low = f"(bvslt {esi} {word(971,32)})"
        targets = {pc:(condition,State(entry.gpr,compare(esi,word(k,32),32))) for pc,condition,k in
                   ((operator.LOW_JOIN,low,1),(operator.HIGH_JOIN,inv(low),971))}
        paths = walk(a,code,operator.START,set(targets),Frame(entry.gpr,entry.flags))
        a.check("numeric",mismatches(paths,targets))
        return a.answers


def inspect(data,new):
    elf = ELFFile(BytesIO(data))
    full = code_at(data,(operator.ENTRY,operator.END))
    require(take(operator.DIS,data,TAG-6,"mov al, byte ptr [rbx + 0xd8]")==TAG and
            take(operator.DIS,data,UPPER-2,"jmp rax")==UPPER,"changed surrounding entry")
    near,short,embedded = [],[],[]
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
                    near.append((base+op.start(),dst))
    require(near==([(TAG+2,UPPER)] if new else []),"near targets",near)
    table = unwind.index(elf)
    base,info = unwind._info(elf)
    def containing(pc):
        if operator.ENTRY<=pc<operator.END:
            return full
        pos = bisect_right(table,(pc,1<<48))-1
        start,slot = table[pos]
        end = start+info._parse_entry_at(slot-base)["address_range"]
        return code_at(data,(start,end)) if pc<end else code_at(data,(end,table[pos+1][0]))
    for pc in range(min(WATCH)-129,max(WATCH)+127):
        op = data[pc]
        if op!=0xeb and not (0x70<=op<=0x7f or 0xe0<=op<=0xe3):
            continue
        dest = pc+2+unpack_from("<b",data,pc+1)[0]
        if dest not in WATCH:
            continue
        code = containing(pc)
        if pc in code:
            short.append((pc,dest))
        else:
            require(any(addr<pc<addr+i.size for addr,i in code.items()),"undecoded short edge")
            embedded.append((pc,dest))
    require(short==[(operator.BRANCH,operator.HIGH_JOIN if new else UPPER)],"short jumps",short)
    for section in elf.iter_sections():
        if section["sh_type"]=="SHT_RELA":
            require(not any(x in WATCH or y in WATCH for x,_,y in iter_unpack("<QQq",section.data())),
                    "relocated branch")
        if section["sh_type"] in ("SHT_DYNSYM","SHT_SYMTAB"):
            require(not any(s["st_value"] in WATCH for s in section.iter_symbols()),"symbol")
    with patch.object(operator,"WATCH",WATCH):
        recovery = operator.ranges(elf,data)
    visible = [(pc,bytes(i.bytes).hex()) for pc,i in full.items()
               if i.group(CS_GRP_CALL) or i.mnemonic in ("pop","push","ret") or
               any(x.type==X86_OP_MEM for x in i.operands)]
    def edges(items):
        return [[hex(a),hex(b)] for a,b in items]
    return dict(image=build.digest(data),fragment=build.digest(data[operator.ENTRY:operator.END]),
                near=edges(near),short=edges(short),embedded=edges(embedded),frame=recovery,
                visible=build.digest(json.dumps(visible).encode()),visible_count=len(visible))
