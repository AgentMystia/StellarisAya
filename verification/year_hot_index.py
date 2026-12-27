"""Symbolically decode the ship index calculation and compare every register before XOR."""
from io import BytesIO
from random import Random
from capstone.x86_const import X86_OP_IMM,X86_OP_REG
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,angle_product,build,unwind
from patcher.year_hot_index import START,JOIN,END
from . import blocks,register_machine as rm,scan_refinement as scans,year_hot_prefix as earlier
from .root_flow import require,take


P = 0x1000193
SEED = 0x811c9dc5
MASK = (1<<32)-1
FIRST,STOP = 0x1ca2ae0,0x1ca2c85
ALIAS = dict(al="rax",cl="rcx",bl="rbx",dl="rdx",dh="rdx")


def model(key):
    """Separate unsigned scalar definition, including all visible intermediates."""
    a,b,c,d = (key>>(8*i)&255 for i in range(4))
    ebp = ((SEED^a)*P&MASK)^b
    ecx = ((ebp*P)&MASK)^c
    before = ecx*P&MASK
    return dict(rax=before,rbp=ebp,rcx=ecx,rbx=d), ((before^d)*P)&MASK


def evaluate(arena,body):
    """The two byte aliases DH and DL cannot be silently interchanged.

    All non-byte writes in this block are 32-bit zero-extending writes.
    Only the ZF immediately set by SHR may be read by a branch.
    """
    seq = {i.address:i for i in body}
    require(len(seq)==len(body) and body[-1].address+body[-1].size==JOIN,
            "bad ship arithmetic interval")
    exits,visited = [],set()
    work = [(START,rm.State.entry().gpr,"true",None)]
    while work:
        pc,regs,domain,zf = work.pop()
        if pc==JOIN:
            exits.append((domain,regs))
            continue
        require(pc in seq,"bad path",hex(pc))
        op = seq[pc]
        visited.add(pc)
        args = op.operands
        nxt = pc+op.size
        require(not any(op.prefix) and op.addr_size==8,"unexpected instruction prefix")
        def read(arg):
            if arg.type==X86_OP_IMM:
                return rm.word(arg.imm,32)
            require(arg.type==X86_OP_REG,"non-register operand",hex(pc))
            name = op.reg_name(arg.reg)
            if arg.size==1:
                require(name in ALIAS,"unexpected byte input",name)
                return rm.smt.extract(regs[ALIAS[name]],8,8 if name=="dh" else 0)
            require(arg.size==4 and name in rm.SHORT,"unexpected register input",name)
            return rm.smt.extract(regs[rm.SHORT[name]],32)
        def write(arg,value):
            require(arg.type==X86_OP_REG,"memory destination")
            name = op.reg_name(arg.reg)
            if arg.size==1:
                require(name in ("al","cl"),"unexpected byte output")
                k = ALIAS[name]
                regs[k] = arena.bind(f"(concat {rm.smt.extract(regs[k],56,8)} {value})")
            else:
                require(arg.size==4 and name in rm.SHORT,"wrong result width")
                regs[rm.SHORT[name]] = arena.bind(rm.extend(value,32))
        if op.mnemonic in ("je","jne"):
            require(zf is not None and scans.immediate(op)==JOIN,"bad index branch")
            take_branch = zf if op.mnemonic=="je" else rm.inv(zf)
            work.append((JOIN,regs.copy(),rm.conjunction(domain,take_branch),None))
            work.append((nxt,regs.copy(),rm.conjunction(domain,rm.inv(take_branch)),None))
            continue
        zf = None
        require(len(args) in (2,3),"unexpected operand count")
        dst,src = args[:2]
        if op.mnemonic=="mov":
            write(dst,read(src))
        elif op.mnemonic=="movzx":
            require(src.size==1 and dst.size==4,"wrong byte extraction")
            write(dst,f"((_ zero_extend 24) {read(src)})")
        elif op.mnemonic=="xchg":
            first,second = read(dst),read(src)
            require(dst.size==src.size==4,"unexpected exchange width")
            write(dst,second)
            write(src,first)
        elif op.mnemonic=="xor":
            write(dst,f"(bvxor {read(dst)} {read(src)})")
        elif op.mnemonic=="imul":
            require(dst.size==4,"wrong multiplication width")
            write(dst,f"(bvmul {read(args[-2])} {read(args[-1])})")
        elif op.mnemonic=="shr":
            require(src.type==X86_OP_IMM and 0<src.imm<32,"shift size")
            write(dst,f"(bvlshr {read(dst)} {read(src)})")
            zf = f"(= {read(dst)} {rm.word(0,32)})"
        else:
            raise ValueError("unexpected operation",op.mnemonic)
        work.append((nxt,regs,domain,zf))
    require(visited==set(seq),"unreachable extra instruction")
    return exits


def prove(old,body,negative=False):
    with rm.Arena() as a:
        original, = evaluate(a,old)
        paths = evaluate(a,body)
        require(len(paths)==2 and original[0]=="true","wrong path count")
        if not negative:
            a.check("zero_key_high",f"(xor {paths[0][0]} (distinct ((_ extract 31 16) rdx) #x0000))")
            a.check("partition",rm.inv(rm.disjunction(*(guard for guard,_ in paths))))
        # All 16 GPRs must match. No memory, FP or vector operation is
        # accepted. The fixed XOR consumes no previous arithmetic status.
        for j,(guard,state) in enumerate(paths):
            differences = rm.disjunction(*(f"(distinct {original[1][k]} {state[k]})"
                                           for k in rm.GPRS))
            if negative:
                continue
            a.check("nonzero" if not j else "zero",rm.conjunction(guard,differences))
        if negative:
            a.check("negative",rm.disjunction(*(rm.conjunction(guard,rm.disjunction(
                *(f"(distinct {original[1][k]} {s[k]})" for k in rm.GPRS))) for guard,s in paths)),"sat")
        return a.answers


def edits(body):
    square, = [t for t in body if t.mnemonic=="imul" and len(t.operands)==3 and
               (t.operands[2].imm&MASK)==P*P&MASK]
    gate, = [t for t in body if t.mnemonic=="je"]
    select, = [t for t in body if t.mnemonic=="shr" and t.operands[1].imm==16]
    low, = [t for t in body if t.mnemonic=="xor" and t.op_str=="cl, bl"]
    return dict(square=(square.address+square.imm_offset,1,0),
                direction=(gate.address,1,0x10000),mask=(select.address+select.imm_offset,8,0x10000),
                byte=(low.address+low.modrm_offset,8,0x10000))


def run_pair(raw,trial,body):
    machines = [blocks.Guest(x) for x in (raw,trial)]
    reg = blocks.REG
    def run(vm,state):
        vm.uc.ctl_set_exits([blocks.B+JOIN,blocks.B+END])
        vm.exits = [blocks.B+JOIN,blocks.B+END]
        vm.enter = blocks.B+START
        require(vm.run(state)==JOIN,"early join")
        before = {k:vm.uc.reg_read(r) for k,r in reg.items() if k!="eflags"}
        vm.uc.ctl_set_exits([blocks.B+END])
        vm.enter = blocks.B+JOIN
        require(vm.run({})==END,"index end")
        after = {k:vm.uc.reg_read(r) for k,r in reg.items()}
        return before,after
    rng = Random(27144646)
    controls = {}
    previous = scans.instructions(raw,START,JOIN)
    for name,(pc,mask,key) in edits(body).items():
        data = bytearray(trial[START:JOIN])
        data[pc-START] ^= mask
        changed = list(rm.DIS.disasm(bytes(data),START))
        altered = blocks.Guest(trial)
        altered.uc.mem_write(blocks.B+START,bytes(data))
        state = blocks.registers(rng)|dict(rdx=key)
        before,after = [run(g,state) for g in (machines[0],altered)]
        require(before!=after,"no mutation witness",name)
        controls[name] = dict(key=key,at=hex(pc),condition=prove(previous,changed,True))
    keys = [0,1,255,256,597,65535,65536,65537,MASK,1<<31,(1<<64)-1]
    keys.extend((k<<(j*8))|0xa5a5000000000000 for j in range(4) for k in range(256))
    keys.extend(rng.getrandbits(64) for _ in range(1024))
    for key in keys:
        state = blocks.registers(rng)|dict(rdx=key)
        orig,new = [run(vm,state) for vm in machines]
        expect,answer = model(key)
        require(orig==new and orig[1]["rax"]==answer and all(orig[0][r]==v for r,v in expect.items()),
                "state mismatch",hex(key))
    return dict(count=len(keys),mutations=controls)


def verify(raw,m,trial,kind):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT
            and raw[FIRST:STOP]==m[FIRST:STOP],"control identity")
    require(m[:START]==trial[:START] and m[JOIN:]==trial[JOIN:] and len(trial)==len(raw),
            "change outside index")
    original = scans.instructions(raw,START,JOIN)
    body = scans.instructions(trial,START,JOIN)
    shape = "xchg" if kind=="X" else "mov"
    require(any(op.mnemonic==shape and "ebp" in op.op_str for op in body),"unexpected variant")
    require(take(rm.DIS,trial,JOIN,"xor eax, ebx","imul eax, eax, 0x1000193")==END,"final arithmetic")
    take(rm.DIS,trial,END,"mov r10d, dword ptr [rdi + 0xa6c]")
    proof = prove(original,body)
    direct = {}
    for name,data in (("original",raw),("trial",trial)):
        elf = ELFFile(BytesIO(data))
        fde_address = dict(unwind.index(elf))[FIRST]
        off,info = unwind._info(elf)
        frame = info._parse_entry_at(fde_address-off)
        require(frame["address_range"]==STOP-FIRST and
                all(unwind._state(frame,p)==unwind._state(frame,START) for p in range(START,END)),
                "different frame")
        code = {t.address:t for t in scans.instructions(data,FIRST,STOP)}
        protected = {pc for pc in code if START<pc<END}
        direct[name] = scans.direct(data,elf,code,protected,protected)
    calls = earlier.ships(raw,trial)
    return dict(original=ORIGINAL,base=angle_product.PRODUCT,candidate=build.digest(trial),
                kind=kind,proof=proof,edges=direct,isolated=run_pair(raw,trial,body),ships=calls)
