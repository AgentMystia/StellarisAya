"""E1. Keep a first match or one-element miss entirely in the original code."""
from collections import Counter
from unittest.mock import patch

import unicorn as uc

from patcher import year_hot_after as emit
from patcher.year_hot_ship import FIRST,HEAD,SECOND,FAST,DELTA,GROUPS
from . import (blocks,countdown,register_machine as rm,scan_refinement as scans,
               year_hot as hot,year_hot_prefix as prefix_trial,year_hot_ship as previous)
from .root_flow import require,take


class Empty(previous.Dispatch):
    def copy(self):
        return Empty(dict(self.gpr),dict(self.flags),self.shift)

    def execute(self,arena,op):
        if op.mnemonic=="movzx" and op.op_str=="eax, dl":
            self.gpr["rax"] = rm.extend(rm.smt.extract(self.gpr["rdx"],8),8)
            return
        super().execute(arena,op)


def after(arena,code,negative=None):
    """At POST the first read has failed. The original full CMP was executed."""
    n = rm.smt.extract("r11",32)
    count = rm.extend(n,32)
    size = f"(bvmul {count} {rm.word(4)})"
    positive = f"(bvsgt {n} {rm.word(0,32)})"
    done = f"(= {n} {rm.word(1,32)})"
    long = f"(bvsgt {n} {rm.word(63,32)})"
    small = rm.conjunction(rm.inv(done),rm.inv(long))
    regs = rm.State.entry().gpr|dict(rax=rm.word(4),r8=rm.word(0),r9=size,r11=count)
    start = previous.Dispatch(regs,rm.compare(size,rm.word(4)))
    cuts = {HEAD+0x53:(done,start),emit.REST:(small,start),
            GROUPS["ship_a"]:(long,previous.Dispatch(regs,{}))}
    paths = rm.walk(arena,code,emit.POST,set(cuts),start)
    wrong = rm.conjunction(positive,rm.mismatches(paths,cuts))
    if negative is None:
        arena.check("after_first",wrong)
    else:
        arena.check("bad_"+str(negative),rm.conjunction(wrong,f"(= {n} {rm.word(negative,32)})"),"sat")


def prefix(raw,trial,kind,code):
    """The old and new empty paths rejoin exactly at the EAX overwrite."""
    require(kind=="E1" and raw[FIRST:emit.EMPTY]==trial[FIRST:emit.EMPTY] and
            raw[emit.EMPTY+2:emit.POST]==trial[emit.EMPTY+2:emit.POST],"modified first observation")
    take(rm.DIS,raw,FIRST+2,"mov r11d, dword ptr [rsi + 0x1c]",
         "test r11d, r11d","jle 0x1ca2b10","mov rcx, qword ptr [rsi + 0x10]",
         "lea r9, [r11*4]","xor r8d, r8d","xor eax, eax","nop dword ptr [rax]")
    take(rm.DIS,raw,HEAD,"cmp dword ptr [rcx + rax], edx","je 0x1ca2b15",
         "add rax, 4","cmp r9, rax","jne 0x1ca2b00","jmp 0x1ca2b53")
    take(rm.DIS,trial,emit.EMPTY,"jle 0x1ca2b4e")
    take(rm.DIS,trial,emit.POST,f"jne {emit.GATE:#x}","jmp 0x1ca2b53","nop")
    take(rm.DIS,trial,emit.GATE,"cmp r11d, 0x3f",f"jg {GROUPS['ship_a']:#x}","cmp r9, rax")
    take(rm.DIS,trial,GROUPS["ship_a"],"cmp r9, rax")
    take(rm.DIS,trial,emit.REST,"cmp dword ptr [rcx + rax], edx","je 0x1ca2b15",
         "add rax, 4","cmp r9, rax",f"jne {emit.REST:#x}","jmp 0x1ca2b53")
    stock = {i.address:i for i in scans.instructions(raw,FIRST,HEAD+0x60)}
    with rm.Arena() as a:
        state = Empty(rm.State.entry().gpr,{})
        old, = rm.walk(a,stock,HEAD+0x10,{HEAD+0x60},state)
        new, = rm.walk(a,code,HEAD+0x4e,{HEAD+0x60},state)
        a.check("empty",rm.inv(old.state.equals(new.state)))
        after(a,code)
        for position,n in ((emit.POST,1),(emit.GATE+4,64)):
            instruction = code[position]
            bad = bytearray(instruction.bytes)
            bad[1 if bad[0]==15 else 0] ^= 1
            modified, = rm.DIS.disasm(bad,position)
            after(a,code|{position:modified},n)
        answers = a.answers
    _,spec,_ = hot.original(raw,"ship_a")
    short = scans.instructions(trial,emit.REST,emit.REST+23)
    return dict(conditions=answers,scalar=countdown.proof(short,spec,HEAD+0x15,HEAD+0x53,"O"))


def path_counts(trial):
    """Observe actual choices rather than inferring them from table length."""
    guest = prefix_trial.Ship(trial)
    u = guest.g.uc
    u.hook_add(uc.UC_HOOK_CODE,guest.change,begin=blocks.B+previous.QUERY+DELTA,
               end=blocks.B+previous.QUERY+DELTA)
    visited = Counter()
    for pc in (HEAD,emit.GATE,emit.REST,GROUPS["ship_a"],previous.QUERY,
               previous.QUERY+DELTA,SECOND,SECOND+DELTA):
        u.hook_add(uc.UC_HOOK_CODE,lambda vm,p,n,_:visited.update((p-blocks.B,)),
                   begin=blocks.B+pc,end=blocks.B+pc)
    outcomes = Counter()
    for length in previous.SIZES:
        for mode in ("first","last","miss"):
            visited.clear()
            guest.run(length,mode,2,True)
            chosen = length>1 and mode!="first"
            long = chosen and length>63
            require(visited[HEAD]==int(length>0) and visited[emit.GATE]==int(chosen)
                    and visited[emit.REST]==(length-1 if chosen and not long else 0)
                    and bool(visited[GROUPS["ship_a"]])==long and
                    visited[previous.QUERY]==int(length>0 and not long)
                    and visited[previous.QUERY+DELTA]==int(long)
                    and bool(visited[SECOND])==(length>0 and not long)
                    and bool(visited[SECOND+DELTA])==long,"wrong execution path",length,mode)
            outcomes["long" if long else "short" if chosen else "unchanged_search"] += 1
    return dict(outcomes)


def check(raw,m,trial):
    with patch.object(previous,"prefix",prefix),patch.object(previous,"unchanged",emit.unchanged),\
            patch.object(previous,"EDIT",(emit.EMPTY,HEAD+0x15)):
        report = previous.prove(raw,m,trial,"E1")
    report.update(complete=previous.complete(raw,trial),publication=previous.changes(raw,trial),
                  paths=path_counts(trial),short_faults={hex(HEAD):hex(emit.REST)})
    return report
