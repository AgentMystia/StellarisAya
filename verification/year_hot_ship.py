"""Check one dispatch, two ordered scans and the unmodified relation between them."""
from collections import Counter
from io import BytesIO
from random import Random
from struct import pack

from capstone import CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL,angle_product,build,unwind
from patcher.year_hot_ship import (FIRST,HEAD,SECOND,STOP,DELTA,FAST,EDIT,MIDDLE,
                                   GROUPS,VERSIONS,unchanged)
from . import (blocks,countdown,page_scan_paths as pages,register_machine as rm,
               scan_refinement as scans,serial_vectors,year_hot as hot,year_hot_prefix as prior)
from .root_flow import require,take


SITES = {k:build.SITES[k] for k in GROUPS}
QUERY = 0x1ca2bf1
MASK = 0x1ca2b89
SIZES = (-2147483648,-1,0,1,2,3,4,7,8,9,15,16,17,18,20,31,32,33,34,47,55,60,62,63,
         64,65,66,80,106,107,108,109,113,114,115,118,125,126,206,214,247,249,252,337)


class Dispatch(prior.State):
    def copy(self):
        return Dispatch(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jg":
            return rm.inv(super().condition("jle"))
        return super().condition(op)


def prefix(raw,trial,kind,code):
    """Only a successful pointer read can reach the positive-count gate."""
    require(kind in VERSIONS and raw[FIRST:EDIT[0]]==trial[FIRST:EDIT[0]],"changed count")
    take(rm.DIS,raw,FIRST+2,"mov r11d, dword ptr [rsi + 0x1c]",
         "test r11d, r11d","jle 0x1ca2b10","mov rcx, qword ptr [rsi + 0x10]")
    seq = scans.instructions(raw,EDIT[0],HEAD)
    require(seq[0].mnemonic=="lea" and seq[0].op_str=="r9, [r11*4]" and
            all(i.mnemonic=="nop" for i in seq[3:]),"wrong stock limit")
    take(rm.DIS,raw,seq[1].address,"xor r8d, r8d","xor eax, eax")
    take(rm.DIS,raw,HEAD+16,"xor r8d, r8d","jmp 0x1ca2b53")
    short = HEAD+(2 if kind=="T63" else 0)
    if kind=="T63":
        take(rm.DIS,trial,short,"cmp dword ptr [rcx + rax], edx","je 0x1ca2b15",
             "add al, 4","cmp r9, rax","jne 0x1ca2b02","jmp 0x1ca2b53")
    else:
        require(raw[HEAD:HEAD+16]==trial[HEAD:HEAD+16],"changed short scan")
    take(rm.DIS,raw,HEAD,"cmp dword ptr [rcx + rax], edx","je 0x1ca2b15",
         "add rax, 4","cmp r9, rax","jne 0x1ca2b00","jmp 0x1ca2b53")
    n = rm.smt.extract("r11",32)
    positive = f"(bvsgt {n} {rm.word(0,32)})"
    long = f"(bvsgt {n} {rm.word(63,32)})"
    initial = rm.State.entry().gpr|{"r11":rm.extend(n,32)}
    size = f"(bvmul {initial['r11']} {rm.word(4)})"
    flags = rm.compare(rm.word(0,32),rm.word(0,32),32)
    del flags["af"]
    model = Dispatch(initial|dict(rax=rm.word(0),r8=rm.word(0),r9=size),flags)
    stop = {short,HEAD+DELTA,HEAD+0x53}
    with rm.Arena() as a:
        path = rm.walk(a,code,EDIT[0],stop,Dispatch(initial,{}))
        # Control-infeasible paths can lead through the shared empty relay.
        zero = Dispatch(initial|dict(r8=rm.word(0)),flags)
        wrong = rm.mismatches(path,{short:(rm.inv(long),model),HEAD+DELTA:(long,model),
                                    HEAD+0x53:("false",zero)})
        a.check("positive",rm.conjunction(positive,wrong))
        entry = Dispatch(initial,rm.compare(n,rm.word(0,32),32))
        del entry.flags["af"]
        path = rm.walk(a,code,HEAD+16,stop,entry)
        wrong = rm.mismatches(path,{short:("false",model),HEAD+DELTA:("false",model),
                                    HEAD+0x53:("true",zero)})
        a.check("empty",rm.conjunction(rm.inv(positive),wrong))
        if kind=="T63":
            # A short cursor starts at zero and increases by 4 up to 4*n.
            # The following full-width CMP replaces every flag changed by ADD.
            q = "rax"
            low = rm.smt.extract(q,8)
            step = f"(concat {rm.smt.extract(q,56,8)} (bvadd {low} {rm.word(4,8)}))"
            inc = countdown.add(q,rm.word(4))
            diff = f"(distinct {step} {inc})"
            domain = rm.conjunction(positive,rm.inv(long),f"(bvult {q} {size})",
                                    f"(= {pages.mask(q,3)} {rm.word(0)})")
            a.check("byte_cursor",rm.conjunction(domain,
                    rm.disjunction(diff,f"(bvugt {inc} {size})",f"(bvule {inc} {q})")))
            a.check("too_large",rm.conjunction(diff,f"(= {q} {rm.word(252)})",
                    f"(= {n} {rm.word(64,32)})",f"(bvult {q} {size})"),"sat")
        return a.answers


def translated(old,new):
    """Exact instruction identity modulo data and code address translations."""
    require(old.address+DELTA==new.address and old.size==new.size and old.id==new.id
            and not old.group(CS_GRP_CALL),"different instruction",hex(old.address))
    if old.group(CS_GRP_JUMP):
        require(scans.immediate(new)==scans.immediate(old)+DELTA,"changed local branch")
    rip = [x for x in old.operands if x.type==X86_OP_MEM and x.mem.base==X86_REG_RIP]
    if not rip:
        require(old.bytes==new.bytes,"changed middle operation",hex(old.address))
    else:
        i = old.disp_offset
        require(old.disp_size==new.disp_size==4 and new.disp_offset==i and
                old.bytes[:i]==new.bytes[:i] and old.bytes[i+4:]==new.bytes[i+4:] and
                old.address+old.disp==new.address+new.disp,"changed data address")


def middle(raw,trial):
    aliases = {}
    for start,end in MIDDLE:
        ref = scans.instructions(raw,start,end)
        copy = scans.instructions(trial,start+DELTA,end+DELTA)
        for old,new in zip(ref,copy,strict=True):
            translated(old,new)
            if old.group(CS_GRP_JUMP):
                t = scans.immediate(old)
                require(t in (HEAD,SECOND,SECOND+0x37,SECOND+0x3f,SECOND+0x74) or
                        any(a<=t<b for a,b in MIDDLE),"unknown middle destination",hex(t))
            if old.mnemonic not in ("lea","nop") and any(x.type==X86_OP_MEM for x in old.operands):
                aliases[hex(old.address)] = hex(new.address)
    for k in (0x37,0x3f,0x74):
        take(rm.DIS,trial,SECOND+k+DELTA,f"jmp {SECOND+k:#x}")
    for head in (HEAD,SECOND):
        aliases[hex(head)] = hex(head+DELTA)
    require(hex(QUERY) in aliases and hex(MASK) in aliases,"missing re-read or mask")
    return aliases


def prove(raw,m,trial,kind):
    require(__debug__ and build.digest(raw)==ORIGINAL and raw[FIRST:STOP]==m[FIRST:STOP],
            "not the original query")
    unchanged(m,trial)
    stock,elf = (ELFFile(BytesIO(t)) for t in (raw,trial))
    extensions = scans.extensions(elf)
    require(set(extensions)=={build.CODE,FAST},"unreviewed unwind entries")
    helper = extensions[FAST]
    end = FAST+helper["address_range"]
    require(scans.covered(elf,FAST,end) and GROUPS["ship_b"]<end<=FAST+1536,"wrong fast bounds")
    off,reader = unwind._info(stock)
    fde = reader._parse_entry_at(dict(unwind.index(stock))[FIRST]-off)
    rule = unwind._state(fde,HEAD)
    require(FIRST+fde["address_range"]==STOP and
            all(unwind._state(fde,p)==rule for p in range(EDIT[0],SECOND+0x37)) and
            all(unwind._state(helper,p)==rule for p in range(FAST,end)),"wrong unwind rule")
    clean,code = {},{}
    for data,desc,program in ((raw,stock,clean),(trial,elf,code)):
        program.update({s.address:s for s in scans.instructions(data,FIRST,STOP)})
    code.update({s.address:s for s in scans.instructions(trial,FAST,end)})
    entry = prefix(raw,trial,kind,code)
    aliases = middle(raw,trial)
    incoming = {}
    for tag,data,desc,program in (("O",raw,stock,clean),("new",trial,elf,code)):
        guarded = {p for p in program if EDIT[0]<=p<EDIT[1] or FAST<=p<end}
        incoming[tag] = scans.direct(data,desc,program,guarded,guarded|{0x1ca2ae9})
    rows = {}
    for name,(_,head,_,hit,miss) in SITES.items():
        orig,spec,_ = hot.original(raw,name)
        target = GROUPS[name]
        hi = GROUPS["ship_b"] if name=="ship_a" else end
        body = scans.instructions(trial,target,hi)
        while body[-1].mnemonic=="nop":
            body.pop()
        front = scans.instructions(trial,head+DELTA,head+DELTA+14)
        require([i.mnemonic for i in front]==["cmp","je","add","jmp"] and
                scans.immediate(front[-1])==target and body[-1].mnemonic=="jmp","wrong anchors")
        for before,after in zip(orig[:3],front[:3],strict=True):
            translated(before,after)
        rows[name] = dict(original=countdown.proof(orig,spec,hit,miss,"O"),
                          layout=hot.layout(body,8),
                          trial=pages.prove(front,body,spec,hit+DELTA,miss+DELTA,"W8"))
    return dict(original=ORIGINAL,base=angle_product.PRODUCT,candidate=build.digest(trial),
                kind=kind,entry=entry,scans=rows,pages=pages.pages(8),incoming=incoming,
                long_faults=aliases,short_faults={} if kind=="L63" else {hex(HEAD):hex(HEAD+2)})


def complete(raw,trial):
    """Re-read the table from a different backing store between the searches."""
    stock,test = prior.Ship(raw),prior.Ship(trial)
    test.g.uc.hook_add(uc.UC_HOOK_CODE,test.change,begin=blocks.B+QUERY+DELTA,
                       end=blocks.B+QUERY+DELTA)
    calls = events = 0
    for n in SIZES:
        for mode in ("first","last","miss"):
            for relation in (0,1,2):
                for publish in (False,True):
                    left,right = [m.run(n,mode,relation,publish) for m in (stock,test)]
                    require(left==right,"different full query",n,mode,relation,publish)
                    calls += 1
                    events += len(left[2])
    return dict(calls=calls,paired_data_events=events)


class Publication:
    """Change a later key after the preceding read, and change both relation and rows."""
    def __init__(self,image):
        self.g = g = serial_vectors.guest(image,SITES)
        self.table = blocks.HEAP+0x10000
        self.keys,self.next,self.rows,self.alt,self.map,self.object,self.vector = (
            blocks.HEAP+i for i in (0x2000,0x3000,0x4000,0x6000,0x8000,0x9000,0xb000))
        u = g.uc
        u.mem_map(blocks.B+0x47c7000,4096,uc.UC_PROT_READ)
        u.mem_write(blocks.B+0x47c7538,blocks.q(self.table))
        for key in (34,36,443):
            u.mem_write(self.table+key*176+168,pack("<I",32))
        g.enter = blocks.B+FIRST
        g.exits = [blocks.B+0x1ca2f00]
        u.ctl_set_exits(g.exits)
        u.hook_add(uc.UC_HOOK_CODE,self.publish)

    def publish(self,u,pc,size,_):
        if not self.g.trace:
            return
        event = self.g.trace[-1]
        # The callback runs at the following instruction. Nothing else
        # consumes the changed key until this precise read has completed.
        if self.changes==0 and event==(uc.UC_MEM_READ,self.keys+self.offset-4,4):
            u.mem_write(self.keys+self.offset,pack("<I",34))
            self.changes += 1
        elif self.changes==1 and event==self.cut:
            # The original count has already been read. The second key,
            # vector pointer and row pointer are still future observations.
            u.mem_write(self.map+8,pack("<I",443))
            u.mem_write(self.vector+0x10,pack("<QII",self.next,self.n,0))
            u.mem_write(self.vector+0x38,blocks.q(self.alt))
            self.changes += 1
        elif self.changes==2 and event==(uc.UC_MEM_READ,self.next+self.offset-4,4):
            u.mem_write(self.next+self.offset,pack("<I",443))
            self.changes += 1

    def run(self,n,at,early):
        g = self.g
        u = g.uc
        self.changes,self.n,self.offset = 0,n,4*at
        self.cut = ((uc.UC_MEM_READ,self.table+34*176+168,1) if early else
                    (uc.UC_MEM_READ,self.rows+16*at,8))
        u.mem_write(self.object+0xa60,pack("<QIII",self.map,1,0,0))
        u.mem_write(self.map,pack("<6I",1,34,36,0,0,0))
        u.mem_write(self.vector+0x10,pack("<QII",self.keys,n,n))
        u.mem_write(self.vector+0x38,blocks.q(self.rows))
        for base in (self.keys,self.next):
            u.mem_write(base,pack("<I",900)*n)
        for addr,id_,value in ((self.rows,34,41),(self.alt,443,59)):
            u.mem_write(addr+at*16,pack("<qII",value,id_,0))
        state = blocks.registers(Random(27144646+at))
        state.update(rdi=self.object,rsi=self.vector,rdx=0xfeed567800000022,rsp=blocks.SP-8)
        u.mem_write(state["rsp"],blocks.q(g.exits[0]))
        g.trace.clear()
        stop = g.run(state)
        regs = {k:u.reg_read(v) for k,v in blocks.REG.items()}
        require(self.changes==3 and regs["rax"]==(118 if early else 100),
                "publication not observed",n,at,self.changes)
        return stop,regs,g.trace.copy()


def changes(raw,trial):
    first,second = Publication(raw),Publication(trial)
    count = events = 0
    for n in (32,33,63,64,65,107,108,114):
        for i in sorted({1,2,7,8,9,15,16,17,n-2,n-1}):
            for early in (False,True):
                a,b = first.run(n,i,early),second.run(n,i,early)
                require(a==b,"unmatched publication",n,i,early)
                count += 1
                events += len(a[2])
    return dict(calls=count,paired_data_events=events,changes_per_call=3)


def negatives(raw,trial,kind):
    """A wrong page mask must put the fault on a non-anchor instruction."""
    old,bad = (serial_vectors.guest(b,SITES) for b in (raw,trial))
    result = {}
    for name,(_,head,_,hit,miss) in SITES.items():
        _,spec,_ = hot.original(raw,name)
        base = GROUPS[name]
        body = rm.DIS.disasm(trial[base:base+320],base)
        mask = next(i for i in body if i.mnemonic=="test" and i.operands[1].imm==4064)
        pc = mask.address+mask.imm_offset
        bad.uc.mem_write(blocks.B+pc,bytes([trial[pc]^16]))
        addr = blocks.END-4
        state = hot.state_for(spec,addr,0,4*107)
        pcs = []
        for vm,offset in ((old,0),(bad,DELTA)):
            vm.enter = blocks.B+head+offset
            vm.exits = [blocks.B+x+offset for x in (hit,miss)]
            vm.uc.ctl_set_exits(vm.exits)
            stop,events,_ = serial_vectors.run(vm,state,addr,hot.OTHER)
            require(stop is None,"fault control unexpectedly returned")
            pcs.append(vm.uc.reg_read(blocks.REG["rip"])-blocks.B)
        require(pcs[0]==head and pcs[1] not in (head,head+DELTA),"missed guard mutation")
        result[name] = dict(mask=hex(pc),old=hex(head),mutated=hex(pcs[1]))
    # Change JG to JLE. In T63 this lets the 64-element scalar cursor wrap.
    cmp = scans.instructions(trial,EDIT[0],EDIT[0]+8)[1]
    at = cmp.address+cmp.size
    take(rm.DIS,trial,at,"jg "+hex(HEAD+16 if kind=="L63" else FAST+27))
    image = bytearray(trial)
    image[at+(1 if image[at]==15 else 0)] ^= 1
    code = rm.code_at(image,EDIT,(FAST,FAST+32))
    try:
        prefix(raw,image,kind,code)
    except ValueError as exc:
        require(exc.args[:2]==("path check","positive"),"wrong negative control",exc.args)
        result["gate"] = hex(at)
    else:
        raise ValueError("accepted wrong dispatch condition")
    return result


def check(raw,m,trial,kind):
    proof = prove(raw,m,trial,kind)
    proof.update(complete=complete(raw,trial),publication=changes(raw,trial),
                 negatives=negatives(raw,trial,kind))
    return proof
