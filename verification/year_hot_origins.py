"""Trace actual direct ship-query arguments and intersect two archived PC streams.

Read only local ELF files and historical samples. No execution or user addresses
in the output. Bounds apply to normal entry, direct in-frame branches and
ordinary System V calls. An opaque source never implies a 16-bit input.
"""
from bisect import bisect_right
from collections import Counter,defaultdict
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack,unpack_from

from capstone import CS_AC_WRITE,CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,angle_product,build,unwind
from .contracts import VOLATILE,register
from .flag_consumers import transfers
from .register_machine import DIS
from .root_flow import require,take
from .year_hot_index import FIRST,START,JOIN,END,STOP


HERE = Path(__file__).resolve().parents[1]
LAB = HERE.parent/"build/static-recompile"
TARGET = range(FIRST,STOP)
WORD = (1<<32)-1
CALLER_SAVED = set(VOLATILE.split())
STACK,FORWARD,FOUR,ARG4 = 0x1ae91d0,0x1c249e0,0x1c48310,0x1ca30c0
PACKED = {0x1c48359:0x30,0x1c4836f:0x34,0x1c4850f:0x38,0x1c488b1:0x3c}


def jump(ins):
    return ins.group(CS_GRP_JUMP) or ins.mnemonic in ("loop","loope","loopne")


def direct(ins):
    if (jump(ins) or ins.group(CS_GRP_CALL)) and ins.operands[0].type==X86_OP_IMM:
        return ins.operands[0].imm
    if ins.mnemonic=="lea" and ins.operands[1].type==X86_OP_MEM:
        mem = ins.operands[1].mem
        if mem.base==X86_REG_RIP:
            return ins.address+ins.size+mem.disp
    return None


class Routine:
    """In-frame normal control flow, including predecessors around loops."""
    def __init__(self,data,start):
        self.start = start
        self.stop = start+len(data)
        self.digest = build.digest(data)
        self.code = {op.address:op for op in DIS.disasm(data,start)}
        self.pcs = list(self.code)
        require(self.pcs and self.pcs[-1]+self.code[self.pcs[-1]].size==self.stop,
                "incomplete caller",hex(start))
        self.pred = defaultdict(set)
        self.unresolved = []
        self.exits = []
        for pc,op in self.code.items():
            if op.group(CS_GRP_RET) or op.mnemonic in ("int3","ud2","hlt"):
                continue
            if jump(op):
                dst = direct(op)
                if dst is None:
                    self.unresolved.append(hex(pc))
                elif start<=dst<self.stop:
                    require(dst in self.code,"branch into instruction",hex(pc))
                    self.pred[dst].add(pc)
                else:
                    self.exits.append([hex(pc),hex(dst)])
                if op.mnemonic=="jmp":
                    continue
            if pc+op.size<self.stop:
                self.pred[pc+op.size].add(pc)
        # Exclude e.g. alignment NOPs reached only by linear disassembly.
        succ = defaultdict(set)
        for pc,parents in self.pred.items():
            for parent in parents:
                succ[parent].add(pc)
        work = [start]
        self.reached = set()
        while work:
            here = work.pop()
            if here not in self.reached:
                self.reached.add(here)
                work.extend(succ[here])

    def containing(self,pc):
        require(self.start<=pc<self.stop,"outside routine")
        return self.code[self.pcs[bisect_right(self.pcs,pc)-1]]

    def suffix(self,pc,items):
        """Require a straight-line suffix whose first op dominates this site."""
        end = self.pcs.index(pc)
        require(end>=items,"short suffix")
        part = self.pcs[end-items:end+1]
        for prev,nxt in zip(part,part[1:]):
            require(nxt!=self.start and self.pred[nxt]=={prev} and
                    not jump(self.code[prev]) and not self.code[prev].group(CS_GRP_CALL),
                    "bypassed definition",hex(nxt))
        return [self.code[q] for q in part[:-1]]

    def interval(self,begin,end):
        """All PCs strictly between the last visit to begin and end."""
        pending = list(self.pred[end])
        done = set()
        require(begin in self.reached and end in self.reached,"unreachable interval")
        while pending:
            p = pending.pop()
            if p==begin or p in done or p not in self.reached:
                continue
            require(p!=self.start,"bypassed origin",hex(begin),hex(end))
            done.add(p)
            pending.extend(self.pred[p])
        return [self.code[p] for p in sorted(done)]

    def sources(self,pc,reg):
        """Over-approximate every possible definition of the low 32 bits.

        A work item denotes the register *before* the instruction. Reaching a
        pair again adds no sources. Follow a conditional move down both arms.
        Record all non-copy definitions, including actual implicit writers.
        """
        require(pc in self.code,"invalid point")
        todo,seen,leaves,copies = [(pc,reg)],set(),set(),set()
        while todo:
            now,name = todo.pop()
            if (now,name) in seen:
                continue
            seen.add((now,name))
            if now==self.start or not self.pred[now]:
                leaves.add((now,name,"argument" if now==self.start else "other_entry",0,WORD))
            for prev in self.pred[now]:
                if pc in self.reached and prev not in self.reached:
                    continue
                op = self.code[prev]
                def save(kind,lo=0,hi=WORD):
                    leaves.add((prev,name,kind,lo,hi))
                if op.group(CS_GRP_CALL):
                    if name in CALLER_SAVED:
                        save("call")
                    else:
                        todo.append((prev,name))
                    continue
                if name not in (register(op.reg_name(r)) for r in op.regs_access()[1]):
                    todo.append((prev,name))
                    continue
                args,m = op.operands,op.mnemonic
                if (not args or args[0].type!=X86_OP_REG or
                        register(op.reg_name(args[0].reg))!=name):
                    save("implicit")
                    continue
                if args[0].size<4:
                    save("partial_write")
                    continue
                if len(args)!=2:
                    save(m)
                    continue
                dst,src = args
                if m.startswith("cmov"):
                    todo.append((prev,name))
                if m in ("mov","movabs","movsxd") or m.startswith("cmov"):
                    if src.type==X86_OP_REG and src.size>=4:
                        todo.append((prev,register(op.reg_name(src.reg))))
                        copies.add(prev)
                    elif src.type==X86_OP_IMM:
                        save("constant",src.imm&WORD,src.imm&WORD)
                    else:
                        save("load")
                elif m=="movzx" and src.size in (1,2):
                    save("zero_extend",0,(1<<(8*src.size))-1)
                elif m in ("sub","xor") and src.type==X86_OP_REG and dst.reg==src.reg:
                    save("constant",0,0)
                elif m=="and" and src.type==X86_OP_IMM:
                    save("mask",0,src.imm&WORD)
                elif m=="shr" and src.type==X86_OP_IMM and dst.size==4:
                    save("right_shift",0,WORD>>(src.imm&31))
                else:
                    save(m)
        result = []
        for loc,name,kind,lo,hi in sorted(leaves):
            item = dict(pc=hex(loc),register=name,kind=kind,bounds=[lo,hi])
            if kind not in ("argument","other_entry"):
                op = self.code[loc]
                item["instruction"] = f"{op.mnemonic} {op.op_str}".strip()
            result.append(item)
        require(result,"no rooted path",hex(pc),reg)
        return dict(sources=result,copies=list(map(hex,sorted(copies))),
                    bounds=[min(v["bounds"][0] for v in result),
                            max(v["bounds"][1] for v in result)])


class Frames:
    def __init__(self,raw):
        self.raw = raw
        self.elf = ELFFile(BytesIO(raw))
        self.index = unwind.index(self.elf)
        self.base,self.reader = unwind._info(self.elf)
        self.seen = {}

    def routine(self,pc):
        i = bisect_right(self.index,(pc,1<<50))-1
        if i<0:
            return None
        addr,slot = self.index[i]
        if addr not in self.seen:
            frame = self.reader._parse_entry_at(slot-self.base)
            require(addr==frame["initial_location"],"wrong FDE",hex(addr))
            end = addr+frame["address_range"]
            if pc>=end:
                return None
            require(list(self.elf.address_offsets(addr,end-addr))==[addr],"wrong RX offset")
            self.seen[addr] = Routine(self.raw[addr:end],addr)
        routine = self.seen[addr]
        return routine if pc<routine.stop else None

    def incoming(self,targets):
        """Separate raw byte matches from instructions on decoded boundaries."""
        hits,embedded,undecoded = {},[],[]
        for segment in self.elf.iter_segments():
            if segment["p_type"]!="PT_LOAD" or not segment["p_flags"]&1:
                continue
            require(segment["p_offset"]==segment["p_vaddr"],"non-identity code segment")
            for src,dst,kind in transfers(segment.data(),segment["p_vaddr"],targets):
                item = [hex(src),hex(dst),kind]
                caller = self.routine(src)
                if caller is None:
                    undecoded.append(item)
                    continue
                ins = caller.containing(src)
                if direct(ins)!=dst:
                    embedded.append(item+[hex(ins.address)])
                    continue
                hits[ins.address] = caller
        reloc = []
        for section in (".rela.dyn",".rela.plt"):
            for addr,_,addend in iter_unpack("<QQq",self.elf.get_section_by_name(section).data()):
                if addend in targets:
                    reloc.append([hex(addr),hex(addend)])
        exports = [hex(s["st_value"]) for s in self.elf.get_section_by_name(".dynsym").iter_symbols()
                   if s["st_value"] in targets]
        return hits,dict(embedded=sorted(embedded),unframed=sorted(undecoded),
                         relocations=reloc,exports=exports)


def vector_address(fn,pc):
    """One fresh argument packet with the final four IDs at offsets 48..63."""
    last, = fn.suffix(pc,1)
    count = 5 if last.op_str.startswith("rdi, ") else 4
    load,store,word,base,*rest = fn.suffix(pc,count)
    require(not rest or rest[0].mnemonic=="mov","unexpected final argument")
    a,b = load.operands
    require(load.mnemonic in ("movaps","movdqa") and load.reg_name(a.reg)=="xmm0" and
            b.type==X86_OP_MEM and b.mem.base==X86_REG_RIP and b.size==16 and
            not b.mem.segment and not b.mem.index,"wrong vector load")
    dest,source = store.operands
    require(store.mnemonic in ("movups","movdqu") and store.reg_name(source.reg)=="xmm0"
            and dest.type==X86_OP_MEM and dest.size==16,"wrong packet store")
    packet,slot = base.operands
    require(base.reg_name(packet.reg)=="rsi","wrong argument packet")
    if base.mnemonic=="mov":
        require(slot.type==X86_OP_REG and base.reg_name(slot.reg)=="rsp","wrong stack base")
        reg,offset = slot.reg,0
    else:
        require(base.mnemonic=="lea" and slot.type==X86_OP_MEM and not slot.mem.index
                and base.reg_name(slot.mem.base) in ("rsp","rbp"),"wrong packet address")
        reg,offset = slot.mem.base,slot.mem.disp
    require(word.mnemonic=="mov" and word.operands[0].size==4 and
            word.operands[1].type==X86_OP_IMM,"wrong following word")
    for arg,delta in ((dest,0x30),(word.operands[0],0x40)):
        require(arg.type==X86_OP_MEM and not arg.mem.index and not arg.mem.segment and
                arg.mem.base==reg and arg.mem.disp==offset+delta,"wrong packet offset")
    return load.address+load.size+b.mem.disp


def check_slot(fn,begin,end,base,offset):
    """No direct overwrite through this base on a path to the later read.

    The local packet is assumed private. This check does not infer that an
    arbitrary different pointer or an external callee cannot alias it.
    """
    for op in fn.interval(begin,end):
        if op.group(CS_GRP_CALL):
            continue
        require(base not in [register(op.reg_name(r)) for r in op.regs_access()[1]],
                "base changed",hex(op.address))
        for arg in op.operands:
            if (arg.type==X86_OP_MEM and arg.access&CS_AC_WRITE and
                    op.reg_name(arg.mem.base)==base):
                require(not arg.mem.index and
                        (arg.mem.disp>=offset+4 or arg.mem.disp+arg.size<=offset),
                        "possible overwritten key",hex(op.address))


def packet_data(frames,addresses):
    image = frames.raw
    regions = {addr:unpack_from("<4I",image,addr) for addr in addresses}
    require(len(regions)==3,"wrong number of constant packets")
    for addr in regions:
        seg, = [s for s in frames.elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                s["p_vaddr"]<=addr and addr+16<=s["p_vaddr"]+s["p_filesz"]]
        require(seg["p_flags"]==4 and seg["p_vaddr"]==seg["p_offset"],"mutable packet")
    overlap = {a+i for a in regions for i in range(-7,16)}
    for name in (".rela.dyn",".rela.plt"):
        for loc,_,_ in iter_unpack("<QQq",frames.elf.get_section_by_name(name).data()):
            require(loc not in overlap,"relocated key packet")
    return {hex(a):list(v) for a,v in regions.items()}


def saved_object_key(fn,pc):
    """Follow stack spills as well as register copies, up to the field read."""
    origin = 0x13b5eb9
    writers = {0x13b5fa4:0x13b5efc,0x13b62a3:0x13b621d,0x13b62bd:0x13b621d}
    loads = set(writers)
    require(fn.code[origin].mnemonic=="mov" and fn.code[origin].op_str=="r13d, dword ptr [r12 + 0x614]" and
            fn.sources(origin,"r12")["sources"]==
            [dict(pc=hex(fn.start),register="rdi",kind="argument",bounds=[0,WORD])],
            "wrong field base")
    require({int(s["pc"],16) for s in fn.sources(pc,"rsi")["sources"]}==loads|{origin},
            "unexpected saved source")
    for loc,source in writers.items():
        require(fn.code[loc].mnemonic=="mov" and fn.code[loc].op_str=="r13d, dword ptr [rsp + 0x14]",
                "wrong spill read")
        check_slot(fn,source,loc,"rsp",20)
    for loc in set(writers.values()):
        op = fn.code[loc]
        require(op.mnemonic=="mov" and op.op_str=="dword ptr [rsp + 0x14], r13d" and
                all(int(t["pc"],16) in loads|{origin} for t in fn.sources(loc,"r13")["sources"]),
                "unrelated spill")
    return dict(base="rdi",field="0x614",read=hex(origin),writers={hex(k):hex(v) for k,v in writers.items()})


def upstream(frames,rows,streams):
    """A second independent direct-edge scan for all seven nonliteral sites."""
    dynamic = {int(pc,16) for pc,t in rows.items() if t["args"]["rdx"]["bounds"][1]>65535}
    require(dynamic=={0x1ae922e,0x1c24a03,0x1ca30ff,*PACKED},"changed nonliteral key sites")
    raw = frames.raw
    stack = frames.routine(STACK)
    take(DIS,raw,0x1ae91de,"mov dword ptr [rsp + 0xc], esi")
    take(DIS,raw,0x1ae922a,"mov edx, dword ptr [rsp + 0xc]","call 0x1ca2ae0")
    require(stack.sources(0x1ae91de,"rsi")["sources"]==
            [dict(pc=hex(STACK),kind="argument",register="rsi",bounds=[0,WORD])],"wrong saved ID")
    check_slot(stack,0x1ae91de,0x1ae922a,"rsp",0xc)
    for call,entry,reg in ((0x1c24a03,FORWARD,"rdx"),(0x1ca30ff,ARG4,"rcx")):
        require(rows[hex(call)]["args"]["rdx"]["sources"]==
                [dict(pc=hex(entry),register=reg,kind="argument",bounds=[0,WORD])],
                "forwarded argument changed",hex(call))
    packet = frames.routine(FOUR)
    take(DIS,raw,0x1c4831e,"mov r13, rsi")
    for pc,offset in PACKED.items():
        src, = rows[hex(pc)]["args"]["rdx"]["sources"]
        pos = int(src["pc"],16)
        op = packet.code[pos]
        require(src["kind"]=="load" and op.mnemonic=="mov" and
                op.op_str.endswith(f", dword ptr [r13 + {offset:#x}]"),"wrong packet field",hex(pc))
        require(packet.sources(pos,"r13")["sources"]==
                [dict(pc=hex(FOUR),kind="argument",register="rsi",bounds=[0,WORD])],"not RSI")
        check_slot(packet,0x1c4831e,pos,"r13",offset)
    targets = {s for p in (STACK,FORWARD,FOUR,ARG4) for s in range(p,frames.routine(p).stop)}
    incoming,extra = frames.incoming(targets)
    data = {hex(p):{} for p in (STACK,FORWARD,FOUR,ARG4)}
    addresses = set()
    for pc,fn in sorted(incoming.items()):
        op = fn.code[pc]
        dest = direct(op)
        if fn.start<=dest<fn.stop:
            continue
        if hex(dest) not in data or op.mnemonic not in ("call","jmp"):
            extra.setdefault("other",[]).append([hex(pc),hex(dest),op.mnemonic])
            continue
        rec = dict(parent=hex(fn.start),end=hex(fn.stop),kind=op.mnemonic,
                   frame=fn.digest,samples=count(streams,[pc]),reachable=pc in fn.reached,
                   indirect=fn.unresolved)
        if dest==FOUR:
            addr = vector_address(fn,pc)
            addresses.add(addr)
            rec["packet"] = hex(addr)
        elif pc==0x1c47adc:
            first,*_ = fn.suffix(pc,8)
            require(first.address==0x1c47ac2,"wrong selector")
            require(take(DIS,raw,first.address,"xor ecx, ecx","cmp bpl, 1","sete cl",
                         "add ecx, 0x3d","lea rsi, [rsp + 8]","mov rdi, rbx",
                         "mov rdx, rax","xor r8d, r8d")==pc,"wrong conditional argument")
            rec["bounds"] = [61,62]
        else:
            reg = {ARG4:"rcx",STACK:"rsi",FORWARD:"rdx"}[dest]
            rec.update(fn.sources(pc,reg))
            if pc==0x13b63ce:
                rec["origin"] = saved_object_key(fn,pc)
        data[hex(dest)][hex(pc)] = rec
    return dict(controls=extra,sites=data,packets=packet_data(frames,addresses))


def profile(ref):
    """Use the same main thread and half-open annual window as register_traffic."""
    folder = LAB/"live"/ref["tag"]
    path = folder/"verified.json"
    identity = json.loads((path if path.is_file() else folder/"identity.json").read_bytes())
    window = json.loads((folder/"profile.json").read_bytes())
    require(identity["image"]==ref["image"]==ORIGINAL and
            identity["date"]==ref["date"] and identity["save"]==ref["save"],"wrong annual input")
    lo,hi = window["start_ns"],window["stop_ns"]
    data = (folder/"whole.tsv").read_bytes()
    require(build.digest(data)==ref["trace"],"wrong profile")
    records = iter(data.splitlines())
    header = next(records).split()
    require(header[:2]==[b"#",b"pid"] and
            header[3::2]==[b"start_ns",b"stop_ns",b"period_ns",b"samples",b"lost"],"profile header")
    pid,begin,end,period,total,lost = map(int,header[2::2])
    require(lo<=begin<hi<=end and hi-lo==ref["window_ns"] and begin-lo==ref["prefix_gap"]
            and period==503000 and not lost and total==ref["total"],"profile window")
    pc,split = Counter(),Counter()
    for row in records:
        if row.startswith(b"#"):
            continue
        stamp,tid,module,offset = row.split(b"\t")
        if not lo<=int(stamp)<hi:
            split["outside"] += 1
        elif int(tid)!=pid:
            split["worker"] += 1
        else:
            split["main"] += 1
            if module==b"main":
                pc[int(offset,16)] += 1
    packed = json.dumps(pc,sort_keys=True,separators=(",",":")).encode()
    require(split==ref["split"] and pc.total()==ref["modules"]["main"] and
            build.digest(packed)==ref["file_pc"],"wrong sampled instruction stream")
    return pc


def count(streams,positions):
    return [sum(pc[p] for p in positions) for pc in streams]


def analyze(raw,streams):
    frames = Frames(raw)
    ship = frames.routine(FIRST)
    require((ship.start,ship.stop)==(FIRST,STOP),"wrong ship-query scope")
    key = ship.sources(START,"rdx")
    require(key["sources"]==[dict(pc=hex(FIRST),register="rdx",kind="argument",
                                 bounds=[0,WORD])] and not ship.unresolved,"first key clobbered")
    hits,extra = frames.incoming(set(TARGET))
    rows,roles,internal = {},{},[]
    for pc,routine in sorted(hits.items()):
        op = routine.code[pc]
        target = direct(op)
        if pc in TARGET:
            internal.append([hex(pc),hex(target)])
            continue
        if target!=FIRST or not (jump(op) or op.group(CS_GRP_CALL)):
            extra.setdefault("other",[]).append([hex(pc),hex(target),op.mnemonic])
            continue
        parent = hex(routine.start)
        if parent not in roles:
            roles[parent] = dict(end=hex(routine.stop),sha256=routine.digest,
                                 samples=count(streams,routine.pcs),indirect=routine.unresolved,
                                 external=routine.exits)
        args = {reg:routine.sources(pc,reg) for reg in ("rdi","rsi","rdx")}
        rows[hex(pc)] = dict(parent=parent,kind=op.mnemonic,args=args,samples=count(streams,[pc]),
                             reachable=pc in routine.reached)
        if op.group(CS_GRP_CALL):
            rows[hex(pc)]["continuation"] = count(streams,[pc+op.size])
    require(rows,"no direct ship caller")
    sections = [FIRST,0x1ca2b00,0x1ca2b10,START,JOIN,END,0x1ca2c00,0x1ca2c10,STOP]
    parts = {}
    for start,end in zip(sections,sections[1:]):
        require(start in ship.code,"unrecognized range",hex(start))
        parts[hex(start)] = dict(stop=hex(end),samples=count(streams,range(start,end)))
    callee = dict(pc=hex(FIRST),end=hex(STOP),sha256=ship.digest,
                  samples=count(streams,TARGET),regions=parts,mask=count(streams,[END]))
    return dict(controls=extra,callee=callee,internal=internal,parents=roles,sites=rows,
                upstream=upstream(frames,rows,streams))


def report():
    refs = json.loads((HERE/"evidence/register-traffic.json").read_bytes())["profiles"]
    require([r["tag"] for r in refs]==["st17sqA","st20s2A"],"wrong stream order")
    streams = list(map(profile,refs))
    results = []
    for file,expected in ((HERE.parent.parent/"bootstrap/stellaris",ORIGINAL),
                          (LAB/"candidates/v28m/stellaris",angle_product.PRODUCT)):
        image = file.read_bytes()
        require(build.digest(image)==expected,"input changed")
        results.append(analyze(image,streams))
        del image
    require(results[0]==results[1],"O/M origins changed")
    samples = [dict(tag=r["tag"],date=r["date"],main=r["split"]["main"],
                    program=r["modules"]["main"],trace=r["trace"]) for r in refs]
    return dict(images=dict(O=ORIGINAL,M=angle_product.PRODUCT),profiles=samples,**results[0])


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
