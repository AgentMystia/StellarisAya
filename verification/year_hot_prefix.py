"""Check scalar prefixes, shared zero-count relays and the ship relation fallback."""
from bisect import bisect_right
from io import BytesIO
from random import Random
from struct import pack
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, angle_product, build, fourth_cost, unwind
from patcher.year_hot_prefix import CHANGES, SITES, TARGETS, WIDTH, unchanged
from . import (blocks, countdown, page_scan_paths as pages, register_machine as rm,
               scan_refinement as scans, serial_vectors, year_hot as hot)
from .root_flow import require,take


class State(rm.State):
    def copy(self):
        return State(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jle":
            f = self.flags
            return f"(or {f['zf']} (distinct {f['sf']} {f['of']}))"
        return super().condition(op)


def fallback(raw,trial):
    """The two existing LEA chains always point to the same end sentinel."""
    pc = 0x1ca2bcb
    require(take(rm.DIS,raw,pc,"add eax, r10d","add eax, 1","movsxd rcx, eax",
                 "lea rax, [rcx + rcx*2]","lea rax, [r9 + rax*4]","lea rcx, [rcx + rcx*2]",
                 "lea rcx, [r9 + rcx*4]","cmp rax, rcx","je 0x1ca2c2d")==0x1ca2be9,
            "unexpected relation miss")
    require(take(rm.DIS,trial,pc,"lea eax, [rax + r10 + 1]","cdqe","imul rcx, rax, 0xc",
                 "add rcx, r9","mov rax, rcx","jmp 0x1ca2c2d","nop")==0x1ca2bdf,
            "unexpected shortened relation miss")
    for data in (raw,trial):
        take(rm.DIS,data,0x1ca2c2d,"mov edx, 0x25f","test r11d, r11d","jg 0x1ca2bf1")
        take(rm.DIS,data,0x1ca2ae6,"test r11d, r11d","jle 0x1ca2b10")
        take(rm.DIS,data,0x1ca2bec,"test r11d, r11d","jle 0x1ca2c37")
        take(rm.DIS,data,0x1ca2c3c,"pop rbx","pop rbp","ret")
    take(rm.DIS,raw,0x1ca2b10,"xor r8d, r8d","jmp 0x1ca2b53")
    take(rm.DIS,raw,0x1ca2c37,"xor eax, eax","add rax, r8")
    old32 = "(bvadd (bvadd ((_ extract 31 0) rax) ((_ extract 31 0) r10)) (_ bv1 32))"
    new32 = "((_ extract 31 0) (bvadd rax (bvadd r10 (_ bv1 64))))"
    with rm.Arena() as solver:
        old = solver.bind(f"((_ sign_extend 32) {old32})")
        new = solver.bind(f"((_ sign_extend 32) {new32})")
        left = f"(bvadd r9 (bvmul (bvadd {old} (bvmul {old} (_ bv2 64))) (_ bv4 64)))"
        right = f"(bvadd (bvmul {new} (_ bv12 64)) r9)"
        solver.check("same_end",f"(distinct {left} {right})")
        solver.check("negative_extension",f"(distinct {old} ((_ zero_extend 32) {new32}))","sat")
        return solver.answers


def initial(raw,trial):
    """MOV and LEA leave flags before XOR dead. Last two XORs remain identical."""
    for name,lo,base,limit,clear in (
            ("combine",0xa37dbe,"rsi","rbx",["xor edx, edx"]),
            ("ship_a",0x1ca2aef,"r11","r9",["xor r8d, r8d","xor eax, eax"])):
        pc = SITES[name][1]
        stock = scans.instructions(raw,lo,pc)
        require(stock[0].mnemonic=="lea" and stock[0].reg_name(stock[0].operands[0].reg)==limit,
                "wrong old size")
        op = stock[0].operands[1].mem
        require(not op.base and not op.disp and not op.segment and op.scale==4 and
                stock[0].reg_name(op.index)==base and stock[0].addr_size==8,"expected times four")
        old = take(rm.DIS,raw,stock[1].address,*clear)
        require(all(t.mnemonic=="nop" for t in scans.instructions(raw,old,pc)),"unexpected prefix")
        take(rm.DIS,trial,lo,f"imul {limit}, {base}, 4",*clear,f"jmp {pc:#x}")


def gate(trial,spec,name,prefix,helper):
    """Partition on the actual low-32 signed comparison, including arbitrary cursors."""
    _,head,_,_,miss = SITES[name]
    reg,end = spec.cursor,spec.limit
    p = "e"+reg[1:]
    post = head+9
    seq = list(rm.DIS.disasm(trial[post:post+12],post,count=2))
    require(seq[0].mnemonic=="cmp" and seq[0].op_str==f"{p}, {4*prefix:#x}" and
            seq[1].mnemonic=="jle","unregistered threshold")
    short = f"(bvsle ((_ extract 31 0) {reg}) {rm.word(4*prefix,32)})"
    exhausted = pages.eq(reg,end)
    gprs = rm.State.entry().gpr
    same = State(gprs,rm.compare(end,reg))
    first,empty = TARGETS[name],None
    group = helper
    code = rm.code_at(trial,*[(a,b) for _,a,b,_,_ in CHANGES.values()])
    code.update({i.address:i for i in helper})
    if name!="combine":
        entry = 0x1ca2b10 if name=="ship_a" else 0x1ca2c37
        take(rm.DIS,trial,entry,f"jmp {first:#x}")
        require(helper[0].mnemonic=="jle","lost empty relay")
        empty = scans.immediate(helper[0])
        first = helper[1].address
        group = [t for t in helper[1:] if t.address<empty]
        tail = (["xor r8d, r8d","jmp 0x1ca2b53"] if name=="ship_a" else
                ["xor eax, eax","add rax, r8","jmp 0x1ca2c3c"])
        require(take(rm.DIS,trial,empty,*tail)==helper[-1].address+helper[-1].size,"empty path")
    with rm.Arena() as solver:
        cuts = {head:(rm.conjunction(short,rm.inv(exhausted)),same),
                miss:(rm.conjunction(short,exhausted),same),
                first:(rm.inv(short),State(gprs,{}))}
        if empty:
            cuts[empty] = ("false",State(gprs,{}))
            start = State(gprs,rm.State.entry().flags)
            paths = rm.walk(solver,code,entry,{first,empty},start)
            solver.check("empty_relay",rm.mismatches(paths,{
                empty:(start.condition("jle"),start),first:(rm.inv(start.condition("jle")),start)}))
        paths = rm.walk(solver,code,post,set(cuts),State(gprs,{}))
        solver.check("gate",rm.mismatches(paths,cuts))
        solver.check("first_prefix",rm.conjunction(
            f"(bvule {reg} {rm.word(4*prefix)})",rm.inv(short)))
        solver.check("threshold",short.replace(reg,rm.word(4*(prefix+1))))
        solver.check("arbitrary_high",rm.conjunction(short,f"(bvugt {reg} {rm.word(1<<32)})"),"sat")
        return solver.answers,group


def long_step(raw,name,group,spec):
    """Apply the full-range auxiliary lemma under a proved, register-neutral edge.

    The jump below is the composition edge, never emitted to any product.
    gate() separately checks the actual linked instructions before this cut.
    """
    _,first,_,hit,miss = SITES[name]
    head = scans.instructions(raw,first,first+9)
    addr = first+9
    bridge = b"\xe9"+pack("<i",group[0].address-addr-5)
    op, = rm.DIS.disasm(bridge,addr)
    require(scans.immediate(op)==group[0].address,"composition edge")
    return pages.prove(head+[op],group,spec,hit,miss,"W8")


def verification(raw,m,trial,prefix):
    require(__debug__ and build.digest(raw)==ORIGINAL and prefix in (8,16),"wrong inputs")
    unchanged(m,trial)
    initial(raw,trial)
    relation = fallback(raw,trial)
    old,new = [ELFFile(BytesIO(x)) for x in (raw,trial)]
    frames = unwind.index(old)
    off,cfi = unwind._info(old)
    extra = scans.extensions(new)
    require(unwind.index(new)[:len(frames)]==frames and set(extra)=={build.CODE,*TARGETS.values()},
            "different unwind table")
    prior = ELFFile(BytesIO(m))
    base,info = unwind._info(prior)
    root = info._parse_entry_at(dict(unwind.index(prior))[build.CODE]-base)
    motion = extra.pop(build.CODE)
    require(motion["address_range"]==root["address_range"]==fourth_cost.PLAN.width and
            all(unwind._state(motion,p)==unwind._state(root,p)
                for p in range(build.CODE,build.CODE+fourth_cost.PLAN.width)),"motion frame")
    rows,specs,parents,helpers = {},{},{},{}
    for name,(_,first,_,hit,miss) in SITES.items():
        site,spec,stop = hot.original(raw,name)
        require(raw[first:first+9]==trial[first:first+9],"changed first comparison",name)
        target = TARGETS[name]
        fde = extra[target]
        end = target+fde["address_range"]
        require(scans.covered(new,target,end),"helper not executable")
        helper = scans.instructions(trial,target,end)
        a,slot = frames[bisect_right(frames,(first,1<<64))-1]
        caller = cfi._parse_entry_at(slot-off)
        b = a+caller["address_range"]
        require(a==hot.PARENTS[name],"wrong parent")
        parents.setdefault((a,b),{})[first] = (spec,stop,hit,miss)
        rule = unwind._state(caller,first)
        require(all(unwind._state(fde,t)==rule for t in range(target,end)),"different frame",name)
        if name!="combine":
            require(unwind._state(caller,0x1ca2b10 if name=="ship_a" else 0x1ca2c37)==rule,
                    "zero edge has a different frame")
        gates,body = gate(trial,spec,name,prefix,helper)
        rows[name] = dict(gate=gates,old=countdown.proof(site,spec,hit,miss,"O"),
                          long=long_step(raw,name,body,spec),layout=hot.layout(body,WIDTH),
                          head=hex(first),bytes=end-target,lanes=WIDTH,arbitrary_cursor=True)
        specs[name],helpers[name] = spec,helper
    incoming = {}
    for desc,data,elf in (("O",raw,old),("P",trial,new)):
        code,protected,allowed = {},set(),set()
        for (lo,hi),sites in parents.items():
            parent = scans.instructions(data,lo,hi)
            code.update({op.address:op for op in parent})
            for p,(_,stop,_,_) in sites.items():
                protected.update(i.address for i in parent if p<=i.address<stop)
                if desc=="O":
                    key = next(k for k,v in SITES.items() if v[1]==p)
                    _,rows[key]["caller"] = scans.entry(parent,sites,p)
            for _,a,b,_,_ in CHANGES.values():
                protected.update(i.address for i in parent if a<=i.address<b)
        if desc=="P":
            for body in helpers.values():
                code.update({op.address:op for op in body})
                protected.update(op.address for op in body)
        allowed.update(protected)
        external = {(i.address,scans.immediate(i)) for i in code.values() if i.address not in protected
                    and i.mnemonic.startswith("j") and scans.immediate(i) in protected}
        require(external=={(0x1ca2ae9,0x1ca2b10),(0x1ca2bef,0x1ca2c37)},
                "unexpected scalar entry",external)
        allowed.update(k for k,_ in external)
        incoming[desc] = scans.direct(data,elf,code,protected,allowed)
    return dict(original=ORIGINAL,base=angle_product.PRODUCT,candidate=build.digest(trial),
                prefix=prefix,width=WIDTH,sites=rows,relation=relation,
                incoming=incoming,pages=pages.pages(WIDTH)),specs


class Ship:
    """An independent second-key publication and a two-slot association table."""
    def __init__(self,data):
        self.g = serial_vectors.guest(data,SITES)
        u = self.g.uc
        u.mem_map(blocks.B+0x47c7000,4096,uc.UC_PROT_READ)
        self.table = blocks.HEAP+0x10000
        u.mem_write(blocks.B+0x47c7538,blocks.q(self.table))
        for key in (597,598,607):
            u.mem_write(self.table+key*176+168,pack("<I",32))
        self.g.enter = blocks.B+0x1ca2ae0
        self.g.exits = [blocks.B+0x1ca2f00]
        u.ctl_set_exits(self.g.exits)
        u.hook_add(uc.UC_HOOK_CODE,self.change,begin=blocks.B+0x1ca2bf1,end=blocks.B+0x1ca2bf1)

    def change(self,u,pc,size,user):
        self.refetches += 1
        if self.publication:
            u.mem_write(self.vec+0x10,blocks.q(self.publication))

    def run(self,n,mode,relation,publish):
        g = self.g
        u = g.uc
        p,self.vec,slots,keys,rows,second = (blocks.HEAP+k for k in
                                             (0x1000,0x3000,0x4000,0x5ffc,0x7000,0x9000))
        u.mem_write(p+0xa60,pack("<QIIB",slots,1,0,int(relation==2)))
        if relation==2:
            table = (1,596,599,2,597,598,0,0,0)
        else:
            table = (relation,597,598,0,0,0,0,0,0)
        u.mem_write(slots,pack("<9I",*table))
        u.mem_write(self.vec+0x10,pack("<QIi",keys,max(n,0),n))
        u.mem_write(self.vec+0x38,blocks.q(rows))
        addresses = list(range(max(n,0)))
        dest = 598 if relation else 607
        i,j = (0,1) if mode=="first" else (n-1,n-2)
        if n>0 and mode!="miss":
            addresses[i] = 597
            if n>1:
                addresses[j] = dest
        if n>0:
            u.mem_write(keys,pack(f"<{n}I",*addresses))
            u.mem_write(second,pack(f"<{n}I",dest,*range(1,n)))
            payload = b"".join(pack("<qII",123*k-1,id_,0) for k,id_ in enumerate(addresses))
            u.mem_write(rows,payload)
        self.publication = second if publish else None
        self.refetches = 0
        state = blocks.registers(Random(27144646))
        state.update(rdi=p,rsi=self.vec,rdx=597,rsp=blocks.SP-8)
        u.mem_write(state["rsp"],blocks.q(g.exits[0]))
        u.mem_write(state["rsp"]-32,b"\xcc"*32)
        g.trace.clear()
        stop = g.run(state)
        regs = {name:u.reg_read(v) for name,v in blocks.REG.items()}
        answer = sum(max(0,min(123*k-1,100000)) for k,key in enumerate(addresses)
                     if key==597 or (key==dest and not publish))
        require(regs["rax"]==answer and self.refetches==int(n>0),"wrong ship return",n,mode,
                relation,publish,answer,regs["rax"])
        return stop,regs,g.trace.copy(),bytes(u.mem_read(state["rsp"]-32,40))


def ships(raw,trial):
    stock,test = Ship(raw),Ship(trial)
    total = transitions = 0
    for n in (-1,0,1,2,4,8,9,16,17,18,20,31,32,47,80,118,206,337):
        for mode in ("first","last","miss"):
            for relation in range(3):
                for publish in (False,True):
                    x,y = [g.run(n,mode,relation,publish) for g in (stock,test)]
                    require(x==y,"ship caller mismatch",n,mode,relation,publish)
                    total += 1
                    transitions += len(x[2])
    return dict(calls=total,paired_data_events=transitions)


def paths(trial,prefix,specs):
    """Measure exact control transfers, never using simulator timing."""
    g = serial_vectors.guest(trial,SITES)
    details = {}
    for name,spec in specs.items():
        body = TARGETS[name]
        seen = []
        hook = g.uc.hook_add(uc.UC_HOOK_CODE,lambda u,p,n,d:seen.append(p),
                             begin=blocks.B+body,end=blocks.B+body)
        try:
            rows = {}
            for length in (1,2,4,8,16,17,47,118,206):
                items = []
                for i in (0,min(1,length-1),length-1,length):
                    seen.clear()
                    content = hot.OTHER*i+hot.MATCH*(length-i)
                    stop,trace,regs = hot.execute(g,name,spec,blocks.HEAP+1024,content,0,4*length)
                    require(stop==SITES[name][3 if i<length else 4] and regs[spec.cursor]==4*i and
                            len(trace)==min(i+1,length) and bool(seen)==(i>prefix),
                            "wrong threshold",name,length,i)
                    items.append(len(seen))
                rows[length] = items
            details[name] = rows
        finally:
            g.uc.hook_del(hook)
    return details


def controls(raw,trial,prefix,specs):
    """Reject a wrong threshold branch, a wrong page mask or a wrong empty relay."""
    old = serial_vectors.guest(raw,SITES)
    evidence = {}
    for name,spec in specs.items():
        body = TARGETS[name]
        code = list(rm.DIS.disasm(trial[body:body+400],body))
        mask = next(t for t in code if t.mnemonic=="test" and t.operands[1].imm==4096-4*WIDTH)
        length = prefix+2*WIDTH+2
        control = [("mask",mask.address+mask.imm_offset,2*WIDTH,blocks.END-4*(prefix+1),
                    hot.OTHER*(prefix+1))]
        early = blocks.HEAP+4096
        if name=="ship_a":
            control.append(("relay",body+1,1,early,hot.OTHER*(prefix+1)+hot.MATCH*length))
        elif name=="ship_b":
            control.append(("bound",0x1ca2be2,1,early,hot.OTHER*length))
        else:
            control.append(("bound",0xa37dca+1,1,early,hot.OTHER*length))
        found = {}
        for key,addr,bit,base,data in control:
            vm = serial_vectors.guest(trial,SITES)
            vm.uc.mem_write(blocks.B+addr,bytes([trial[addr]^bit]))
            left,right = [hot.execute(g,name,spec,base,data,0,4*length) for g in (old,vm)]
            require(left!=right,"undetected negative control",name,key)
            if key=="mask":
                require(left[0] is None and right[0] is None and left[2]["rip"]!=right[2]["rip"],
                        "missing page difference")
            found[key] = dict(at=hex(addr),reads=[len(x[1]) for x in (left,right)],
                              changed=[r for r in blocks.REG if left[2][r]!=right[2][r]])
        evidence[name] = found
    return evidence


def check(raw,m,trial,prefix):
    row,specs = verification(raw,m,trial,prefix)
    with patch.object(build,"PRECISE_SCANS",SITES):
        row["boundaries"] = scans.boundary_runs(raw,trial,specs,row["sites"])
    guests = [serial_vectors.guest(b,SITES) for b in (raw,trial)]
    for name,spec in specs.items():
        site = row["sites"][name]
        site["guards"] = hot.test_guards(guests,name,spec,WIDTH+prefix)
        site["publish"] = hot.publish(guests,name,spec,WIDTH+prefix//2)
    row.update(ships=ships(raw,trial),merge=hot.merge_calls(raw,trial),
               visits=paths(trial,prefix,specs),negative=controls(raw,trial,prefix,specs))
    return row
