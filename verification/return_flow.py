"""Propagate uncertain RAX parts up direct callers, including recursive tails.

The contract is ordinary ABI control flow. Every new call preserves saved
registers and supplies fresh, well-defined results for consumed volatile bits.
Keep potential argument and varargs forwarding as separate obligations.
Private spills, undecoded entries, dynamic dispatch and EH are not implicitly
safe. Record each unresolved use and stop just that path.
"""
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from . import postcall as p
    from .flag_consumers import code_at, dis, transfers, unwind
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import postcall as p
    from flag_consumers import code_at, dis, transfers, unwind
    from root_flow import require, take


RAX, AL = p.units("rax"), p.units("al")
PADDING = (0x163FE47,0x163FF1A)
SPILL = 0x114D428
PASS = 0xA31340
LANES = (0,1,2,2,3,3,3,3)
SLOTS = {0xE0D823,0xE0D89A,0xE0D8A8,0xE0D910,0x10C2703,0x10FCF46,0x13EE833,0x14DF4F9,0x18B30DA,
         0x18FE682,0x19DDE24,0x1AA2478,0x1AA2483,0x1B190CA}


def edges(i):
    if i.group(CS_GRP_RET):
        return
    if i.group(CS_GRP_JUMP):
        require(i.operands[0].type==X86_OP_IMM,"unresolved jump",hex(i.address))
        yield i.operands[0].imm
    if i.mnemonic=="call" and i.operands[0].type==X86_OP_IMM and i.operands[0].imm in p.NORETURN:
        return
    if i.mnemonic!="jmp":
        yield i.address+i.size


def spills(data,decode):
    # PUSH stores the unspecified bits. Before any stack read or callback
    # both paths overwrite the entire word or discard it by moving RSP.
    take(dis,data,PADDING[0],"push rax","mov r14, rsi","mov r15, rdi","mov qword ptr [rsp], 0")
    take(dis,data,PADDING[1],"push rax","mov ebp, dword ptr [rdi + 0x1c]","test ebp, ebp",
         "jle 0x164002c","mov r14, rsi","mov r15, rdi","lea rax, [rdi + 0x98]",
         "mov qword ptr [rsp], rax")
    take(dis,data,0x164002C,"add rsp, 8","pop rbx","pop r12","pop r13","pop r14","pop r15",
         "pop rbp","ret")
    take(dis,data,0x114CA60,"push rbp","mov rbp, rsp","push r15","push r14","push r13",
         "push r12","push rbx","sub rsp, 0x488")
    start = take(dis,data,SPILL-2,"mov al, 1","mov dword ptr [rbp - 0x40], eax")
    pending,seen,low,overwritten = [start],set(),set(),set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(0x114CA60<=pc<0x114D83A,"slot escaped frame",hex(pc))
        i = decode(pc)
        if i.mnemonic=="pop" and i.op_str=="rbp":
            take(dis,data,pc,"pop rbp","ret")
            continue
        require(not p.access(i)[1]&p.units("rbp"),"changed frame base",hex(pc))
        for o in i.operands:
            if o.type!=X86_OP_MEM or i.mnemonic=="nop":
                continue
            require(i.reg_name(o.mem.index)!="rbp","frame index",hex(pc))
            if i.reg_name(o.mem.base)!="rbp":
                continue
            require(not o.mem.index,"indexed spill",hex(pc))
            if o.mem.disp>=-0x3c or o.mem.disp+o.size<=-0x40:
                continue
            if i.mnemonic=="test" and i.op_str=="byte ptr [rbp - 0x40], 1":
                low.add(pc)
            else:
                require(i.mnemonic=="mov" and i.op_str in (
                        "dword ptr [rbp - 0x40], 0","dword ptr [rbp - 0x40], eax",
                        "qword ptr [rbp - 0x40], rsi"),"live high spill read",hex(pc))
                overwritten.add(pc)
        if pc not in overwritten:
            pending.extend(edges(i))
    require(low=={0x114D420} and 0x114D68C in overwritten,"missing spill paths",low,overwritten)
    return dict(positions=len(seen),low=[hex(x) for x in sorted(low)],
                overwrite=[hex(x) for x in sorted(overwritten)],padding=list(map(hex,PADDING)))


def passthrough(data):
    # A zero ESI returns the incoming RAX unchanged, even though this is
    # an ordinary nonvariadic call. At every caller take the union of
    # that identity edge and the nonzero edge, which kills RAX first.
    take(dis,data,PASS,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x78","mov dword ptr [rsp + 0xc], esi","test esi, esi","je 0xa3168d",
         "mov r15, rdi","lea rax, [rsp + 0x28]")
    take(dis,data,0xA3168D,"add rsp, 0x78","pop rbx","pop r12","pop r13","pop r14",
         "pop r15","pop rbp","ret")


def step(i,v):
    if i.address in PADDING or i.address==SPILL:
        # Only enabled after checking spills(). No changed address inputs.
        require(v<=RAX and not v&AL,"unproved private spill",hex(i.address))
        return v
    if i.mnemonic=="sbb" and i.op_str=="eax, eax":
        # The result and arithmetic flags depend only on incoming CF.
        require("flags" not in v,"possibly different carry",hex(i.address))
        return v-RAX
    return p.transfer(i,v)


def stack_step(i,v,stores,slots=SLOTS):
    """Track dirty bytes in named private frame slots, separately from registers.

    No aliasing through other bases, stack arguments, signals or debugger reads.
    Remember byte numbers on spill, coarsen to the containing lane on reload.
    """
    memory = {x for x in v if isinstance(x,tuple)}
    regs = v-memory
    if i.mnemonic=="push" and i.op_str=="rax" and regs&RAX and i.address not in PADDING:
        require(not memory,"nested private push")
        stores.add(i.address)
        return regs|{("rsp",b) for b,k in enumerate(LANES) if "rax."+str(k) in regs}
    if not memory and i.address not in slots:
        return step(i,regs)
    for base in {key for key,_ in memory}:
        if i.mnemonic=="call":
            continue
        if base=="rsp" and i.mnemonic=="add" and i.op_str.startswith("rsp, "):
            size = i.operands[1].imm
            require(0<size and all(k!=base or 0<=b<size for k,b in memory),"partial stack release")
            memory = {(k,b) for k,b in memory if k!=base}
        elif base=="rbp" and i.mnemonic=="pop" and i.op_str=="rbp":
            memory = {(k,b) for k,b in memory if k!=base}
        else:
            require(not (p.access(i)[1]&p.units(base)) or i.group(CS_GRP_RET),"stack pivot")
    for m in i.operands:
        if m.type!=X86_OP_MEM or i.mnemonic=="nop":
            continue
        base = i.reg_name(m.mem.base)
        if not any(k==base for k,b in memory) and (i.address not in slots or base not in ("rbp","rsp")):
            continue
        require(not m.mem.index and not m.mem.segment,"stack index")
        span = [(base,m.mem.disp+b) for b in range(m.size)]
        hit = memory.intersection(span)
        if not hit and i.address not in slots:
            continue
        require(i.mnemonic in ("mov","movabs") and len(i.operands)==2,"possible slot observer")
        dst,src = i.operands
        if dst.type==X86_OP_MEM:
            memory.difference_update(span)
            if src.type==X86_OP_REG:
                name = i.reg_name(src.reg)
                dirty = regs&p.units(name)
                if dirty:
                    require(i.address in slots and src.size==m.size and m.size in (4,8)
                            and not regs&p.units(base),"unlisted spill")
                    stores.add(i.address)
                    memory.update(k for b,k in enumerate(span)
                                  if p.register(name)+"."+str(LANES[b]) in dirty)
                    return regs|memory
        else:
            require(dst.type==X86_OP_REG and dst.size==m.size and m.size in (4,8),"partial reload")
            name = p.register(i.reg_name(dst.reg))
            require(name.startswith("r"),"vector reload")
            after = step(i,regs)
            return memory|after|{name+"."+str(LANES[b]) for b,k in enumerate(span) if k in hit}
    return memory|step(i,regs)


def prefix(decode,start,dirty):
    """Does an incoming argument part reach a read or another boundary?

    Stop before nested calls, including those that could forward AL.
    A residual RAX at RET also needs a separate caller-side argument.
    """
    seen,work = {},[(start,dirty)]
    reasons = set()
    while work:
        pc,v = work.pop()
        if v<=seen.get(pc,set()):
            continue
        v = seen[pc] = seen.get(pc,set())|v
        i = decode(pc)
        if i.mnemonic=="call":
            reasons.add("nested")
        elif i.group(CS_GRP_RET):
            if v&RAX:
                reasons.add("return")
        elif i.group(CS_GRP_JUMP) and i.operands[0].type!=X86_OP_IMM:
            reasons.add("jump")
        else:
            try:
                # No private stack premise for the new callee here.
                after = p.transfer(i,v)
            except ValueError:
                reasons.add("input")
                continue
            work.extend((dest,after) for dest in edges(i))
    return reasons


class Analysis:
    def __init__(self,data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.index = unwind.index(self.elf)
        self.addr,self.info = unwind._info(self.elf)
        self.decode = lru_cache(None)(lambda pc:code_at(data,pc))
        self.frame = lru_cache(None)(self._frame)
        self.parents = defaultdict(list)
        self.todo,self.summary = deque(),{}
        self.stops,self.calls,self.returns = defaultdict(set),defaultdict(set),set()
        self.reached,self.branches = set(),set()
        self.stores,self.exits = set(),set()
        self.identity = set()

    def _frame(self,pc):
        start,offset = self.index[bisect_right(self.index,(pc,1<<48))-1]
        record = self.info._parse_entry_at(offset-self.addr)
        require(record["initial_location"]==start and start<=pc<start+record["address_range"],
                "missing frame",hex(pc))
        return start

    def segments(self):
        for seg in self.elf.iter_segments():
            if seg["p_type"]=="PT_LOAD" and seg["p_flags"]&1:
                require(seg["p_vaddr"]==seg["p_offset"],"unexpected code mapping")
                yield seg["p_vaddr"],seg.data()

    def incoming(self):
        # Index rel32 CALL/JMP once. Recheck the resulting closure with
        # short and conditional encodings as well, including unaligned hits.
        entries = {x for x,_ in self.index}
        for base,block in self.segments():
            for m in re.finditer(rb"[\xe8\xe9]",block):
                end = m.end()+4
                if end<=len(block):
                    target = base+end+struct.unpack_from("<i",block,end-4)[0]
                    if target in entries:
                        self.parents[target].append((base+m.start(),m.group().hex()))
            for m in re.finditer(rb"\xeb",block):
                off = m.start()
                if off+2<=len(block):
                    target = base+off+2+struct.unpack_from("<b",block,off+1)[0]
                    if target in entries:
                        self.parents[target].append((base+off,"0xeb"))

    def transition(self,i,v):
        return stack_step(i,v,self.stores)

    def call(self,i,v,after):
        pc = i.address
        self.calls[pc] |= v
        if i.operands[0].type==X86_OP_IMM and i.operands[0].imm in p.NORETURN:
            self.exits.add(pc)
        after = {x for x in after if x in p.SAVED or isinstance(x,tuple)}
        if i.operands[0].type==X86_OP_IMM and i.operands[0].imm==PASS and v&RAX:
            after |= v&RAX
            self.identity.add(pc)
        return after

    def jump(self,pc):
        return ()

    def follow(self,at,dirty):
        origin = self.frame(at)
        pending,seen = [(at+5,dirty)],{}
        while pending:
            pc,v = pending.pop()
            if v<=seen.get(pc,set()):
                continue
            self.reached.add(pc)
            v = seen[pc] = v|seen.get(pc,set())
            i = self.decode(pc)
            try:
                after = self.transition(i,v)
            except ValueError:
                self.stops[("input",pc)].add(at)
                continue
            if i.group(CS_GRP_RET):
                require(not after&p.SAVED,"unrestored saved register",hex(pc))
                if after&RAX:
                    self.returns.add((at,pc))
                    self.todo.append((origin,after&RAX))
                continue
            if i.mnemonic=="call":
                after = self.call(i,v,after)
            if i.group(CS_GRP_JUMP) and i.operands[0].type!=X86_OP_IMM:
                targets = self.jump(pc)
                if targets:
                    pending.extend((dest,after) for dest in targets)
                else:
                    self.stops[("jump",pc)].add(at)
                continue
            if after:
                pending.extend((dest,after) for dest in edges(i))

    def propagate(self,seeds):
        self.todo.extend(seeds)
        while self.todo:
            fn,v = self.todo.popleft()
            if v<=self.summary.get(fn,set()):
                continue
            v = self.summary[fn] = v|self.summary.get(fn,set())
            for at,op in self.parents[fn]:
                self.branches.add((at,fn,op))
                if op=="e8":
                    self.follow(at,v)
                else:
                    self.todo.append((self.frame(at),v))

    def arguments(self):
        obligations = defaultdict(list)
        checked = {}
        for pc,v in sorted(self.calls.items()):
            dirty = v&(p.ARGS|AL)
            if not dirty:
                continue
            arg = self.decode(pc).operands[0]
            if arg.type!=X86_OP_IMM:
                key = "indirect"
            elif pc in self.identity and dirty<=AL:
                key = "propagated"
            else:
                pair = (arg.imm,frozenset(dirty))
                if pair not in checked:
                    checked[pair] = prefix(self.decode,*pair)
                key = "+".join(sorted(checked[pair])) or "dead"
            obligations[key].append(hex(pc))
        return dict(checked=len(checked),counts={k:len(v) for k,v in obligations.items()},
                    open={k:v for k,v in obligations.items() if k not in ("dead","propagated")})

    def certificate(self):
        # Compare the actual facts, including the dirty register and
        # frame-byte sets. The report also carries a compact digest.
        return dict(incoming=sorted(self.branches),outward=sorted(self.returns),
                    positions=sorted(self.reached),
                    entries=[(pc,sorted(v)) for pc,v in sorted(self.summary.items())],
                    calls=[(pc,sorted(map(str,v))) for pc,v in sorted(self.calls.items())])

    def result(self):
        # postcall.analyze also binds every assumed nonreturning PLT stub
        # to its dynamic relocation before we can cut off exceptional paths.
        returns = p.analyze(self.data,p.patch.SITES)["potentially_unspecified_at_return"]
        require({int(k,16) for k in returns}==p.UNUSED|p.LOW_ONLY,"changed return set")
        private = spills(self.data,self.decode)
        passthrough(self.data)
        seeds = [(self.frame(int(k,16)),set(v)) for k,v in returns.items()]
        for key,v in returns.items():
            take(dis,self.data,int(key,16),"ret")
            require(set(v)<=RAX and (int(key,16) in p.UNUSED or not set(v)&AL),"bad return parts")
        self.incoming()
        self.propagate(seeds)
        targets = set(self.summary)
        extra,taken_address,unaligned = set(),set(),set()
        for base,block in self.segments():
            for item in transfers(block,base,targets):
                if item in self.branches:
                    continue
                pc,fn,op = item
                if op=="lea":
                    taken_address.add(pc)
                    continue
                start = self.frame(pc)
                ins = next((i for i in dis.disasm_lite(self.data[start:pc+15],start)
                            if i[0]+i[1]>pc),None)
                require(ins is not None,"missing branch boundary",hex(pc))
                if ins[0]<pc:
                    unaligned.add(pc)
                else:
                    extra.add(item)
        taken = Counter()
        for name in (".rela.dyn",".rela.plt"):
            for _,_,dest in struct.iter_unpack("<QQq",self.elf.get_section_by_name(name).data()):
                if dest in targets:
                    taken[dest]+=1
        first = {fn for fn,v in seeds}
        direct = [pc for pc,fn,op in self.branches if op=="e8"]
        stops = [dict(reason=reason,pc=hex(pc),op=self.decode(pc).mnemonic+" "+self.decode(pc).op_str,
                      sources=sorted(map(hex,sources))) for (reason,pc),sources in sorted(self.stops.items())]
        relevant = {pc:v&(p.ARGS|AL) for pc,v in self.calls.items() if v&(p.ARGS|AL)}
        return dict(private=private,seed_entries=sorted(map(hex,first)),
                    first_calls=sum(fn in first and op=="e8" for _,fn,op in self.branches),
                    entries=len(targets),direct=len(direct),tails=len(self.branches)-len(direct),
                    positions=len(self.reached),outward_returns=len(self.returns),
                    tracked_private=sorted(map(hex,self.stores)),
                    identity_calls=len(self.identity),
                    noreturn=sorted(map(hex,self.exits)),next_calls=len(self.calls),
                    pending_al=sum(bool(v&AL) for v in relevant.values()),
                    pending_arguments=[hex(pc) for pc in sorted(relevant) if relevant[pc]&p.ARGS],
                    relocation_entries=len(taken),relocations=sum(taken.values()),
                    extra=[[hex(pc),hex(fn),op] for pc,fn,op in sorted(extra)],
                    unaligned=len(unaligned),address_lea=len(taken_address),
                    prefixes=self.arguments(),
                    stops=stops)


def verify(stock,product):
    def run(data):
        study = Analysis(data)
        report = study.result()
        study.decode.cache_clear()
        study.frame.cache_clear()
        return report,study.certificate()
    report,facts = run(stock)
    other,comparison = run(product)
    require(report==other,"different caller propagation",sorted(k for k in report if report[k]!=other[k]))
    require(facts==comparison,"different caller facts",sorted(k for k in facts if facts[k]!=comparison[k]))
    digest = hashlib.sha256(json.dumps(facts,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return dict(images=[hashlib.sha256(b).hexdigest() for b in (stock,product)],facts_sha256=digest,
                **report,scope="Normal direct rel32 calls and rel8/rel32 unconditional tails to indexed "
                "frame entries. ABI calls, private stack bytes with no aliases or argument exposure, "
                "stable returns, no asynchronous reads. Open prefix, dispatch and unwind obligations "
                "are outside the normal-path conclusion.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
