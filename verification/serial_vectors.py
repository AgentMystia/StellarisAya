"""Compare each unrolled scalar search to the original at the same load bias.

Check every GP register and status flag on normal exits. On read faults,
compare the full memory access prefix, fault address and width. The two
cursor registers are internal until a normal exit. Native signal unwind
and the caller's saved registers are checked by native_frames.py.
"""
from bisect import bisect_right
import io
import json
from pathlib import Path
import random
import re
import struct
import sys

import unicorn as uc
from capstone.x86_const import X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from . import blocks, contracts, layout, search
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from verification import blocks, contracts, layout, search
from patcher import build, unwind, ORIGINAL, V12U

B, END, REG = blocks.B, blocks.END, blocks.REG
dis = layout.dis


def incoming(raw,sites,loops=None,other=None):
    """Check direct entries in the executable segments and RELA addends.

    Check possible rel32 opcodes even outside functions. For short branches
    distinguish apparent opcodes inside other instructions by decoding from
    the enclosing FDE. This does not rule out computed indirect targets.
    """
    elf = ELFFile(io.BytesIO(raw))
    ranges = [(a,b) for _,a,b,_,_ in sites.values()]
    targets = {p for a,b in ranges for p in range(a,b)}
    neighbors = {a:b for _,a,b,_,_ in (other or {}).values()}
    # A call to a non-search redirect's *first* instruction is legal.
    # No instruction from outside it may enter the overwritten interior.
    interior = {p for a,b in neighbors.items() for p in range(a+1,b)}
    targets.update(interior)
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_flags']&1:
            continue
        text,base = segment.data(),segment['p_vaddr']
        for op in re.finditer(rb'[\xe8\xe9]|\x0f[\x80-\x8f]',text):
            pos = op.end()
            if pos+4<=len(text):
                dest = base+pos+4+struct.unpack_from('<i',text,pos)[0]
                assert dest not in targets, (hex(base+op.start()),hex(dest))
    rel = elf.get_section_by_name('.rela.dyn').data()
    assert all(value not in targets for _,_,value in struct.iter_unpack('<QQq',rel))
    fdes = unwind.index(elf)
    addr,info = unwind._info(elf)
    back, embedded = [], []
    for a,b in ranges:
        _,slot = fdes[bisect_right(fdes,(a,1<<40))-1]
        frame = info._parse_entry_at(slot-addr)
        lo = frame['initial_location']
        hi = lo+frame['address_range']
        ins = {pc:(n,op,arg) for pc,n,op,arg in dis.disasm_lite(raw[lo:hi],lo)}
        assert a in ins and b in ins
        if loops is not None:
            search.verify_entry(dis.disasm(raw[lo:hi],lo),a,loops[a])
        hits = []
        for pc in range(a-129,b+126):
            op = raw[pc]
            if op!=0xeb and not (0x70<=op<=0x7f or 0xe0<=op<=0xe3):
                continue
            target = pc+2+struct.unpack_from('b',raw,pc+1)[0]
            if not a<=target<b:
                continue
            if pc not in ins:
                assert any(k<pc<k+v[0] for k,v in ins.items()), (hex(pc),hex(target))
                embedded.append(hex(pc))
                continue
            assert ins[pc]==(2,'jne',hex(a)) and pc>=b
            hits.append(hex(pc))
        assert len(hits)==1
        back.extend(hits)
    report = dict(rel32=0,relocation_addends=0,local_back_edges=back,embedded=embedded)
    if other:
        embedded_other = []
        for a,b in neighbors.items():
            _,slot = fdes[bisect_right(fdes,(a,1<<40))-1]
            f = info._parse_entry_at(slot-addr)
            lo,hi = f['initial_location'],f['initial_location']+f['address_range']
            spans = list(dis.disasm_lite(raw[lo:hi],lo))
            for pc in range(a-129,b+126):
                op = raw[pc]
                if a<=pc<b or not (op==0xeb or 0x70<=op<=0x7f or 0xe0<=op<=0xe3):
                    continue
                dest = pc+2+struct.unpack_from('b',raw,pc+1)[0]
                if a<dest<b:
                    assert any(k<pc<k+n for k,n,_,_ in spans), (hex(pc),hex(dest))
                    embedded_other.append(hex(pc))
        report.update(other_sites=sorted(other),other_embedded=embedded_other)
    return report


def bounds(width,step,*,precise=False,lanes=8):
    """Check the decoded lane and cursor arithmetic at 64-bit width."""
    from verification.fixed_predicates import Solver
    assert lanes in (4, 8)
    # n and i count elements. An unrolled iteration compares at offset
    # off*scale + lane*width; on a hit it restores off + lane*step.
    domain = f"""
    (reset) (set-logic QF_BV)
    (declare-const n (_ BitVec 64))
    (declare-const i (_ BitVec 64))
    (declare-const lane (_ BitVec 64))
    (define-fun lanes () (_ BitVec 64) (_ bv{lanes} 64))
    (assert (and (bvugt n (_ bv0 64)) (bvule n (_ bv2147483647 64))
                 (bvule i n) (bvult lane lanes)))
    (define-fun stride () (_ BitVec 64) (_ bv{step} 64))
    (define-fun bytes () (_ BitVec 64) (_ bv{width} 64))
    (define-fun off () (_ BitVec 64) (bvmul i stride))
    (define-fun end () (_ BitVec 64) (bvmul n stride))
    (define-fun block () (_ BitVec 64) (_ bv{lanes*step} 64))
    (define-fun last () (_ BitVec 64) (bvsub end block))
    (define-fun full () Bool (and (bvuge end block) (bvule off last)))
    (define-fun pos () (_ BitVec 64) (bvadd i lane))
    (define-fun addr () (_ BitVec 64)
        (bvadd (bvmul off (_ bv{width//step} 64)) (bvmul lane bytes)))
    (define-fun next () (_ BitVec 64) (bvadd off block))
    """
    # The equivalence holds for every i, including the first and the
    # post-increment i+lanes. Omitting the first JB must admit an unsafe block.
    claims = {
        "block": "(xor full (bvule (bvadd i lanes) n))",
        "lane": """(and full (or (bvuge pos n)
                    (distinct addr (bvmul pos bytes))
                    (distinct (bvadd off (bvmul lane stride)) (bvmul pos stride))
                    (distinct (bvadd last block) end)))""",
        "advance": """(and full (or (bvule next off) (bvugt next end)
                       (xor (bvule next last) (bvule (bvadd i (bvadd lanes lanes)) n))))""",
        "tail": """(and (bvult i n) (not full)
                    (or (bvuge (bvsub end off) block) (bvugt (bvadd off stride) end)
                        (bvule (bvadd off stride) off)))""",
        "without_first_bound": "(and (= i (_ bv0 64)) (bvult n lanes) (bvule off last))",
    }
    if precise:
        # Invariant at a block boundary: the first i comparisons missed.
        # stop is the first match or fault in this block, lanes for all
        # misses. This covers a global first stop p >= i by taking
        # min(p-i,lanes), including p=n. Leave later outcomes unconstrained.
        domain += f"""
        (declare-const stop (_ BitVec 8))
        (declare-const bits (_ BitVec 8))
        (define-fun count () (_ BitVec 8) ((_ extract 7 0) lanes))
        (assert (bvule stop count))
        (assert (bvule bits (_ bv{(1<<lanes)-1} 8)))
        (define-fun j () (_ BitVec 8) ((_ extract 7 0) lane))
        (define-fun bit () (_ BitVec 8) (bvshl #x01 j))
        (define-fun reaches ((mask (_ BitVec 8))) Bool
            (= (bvand mask (bvsub bit #x01)) #x00))
        (define-fun taken () Bool (and (reaches bits) (distinct (bvand bit bits) #x00)))
        """
        for k in range(lanes):
            domain += f"""
            (assert (=> (bvule (_ bv{k} 8) stop)
                    (= (= ((_ extract {k} {k}) bits) #b1) (= (_ bv{k} 8) stop))))
            """
        # serial_loop binds immediate JE after each same-width CMP. Lane
        # k is read iff all lower bits are clear. A full miss re-establishes
        # the invariant at i+lanes, or enters the identical scalar suffix.
        claims.update(
            read_prefix="(and full (xor (reaches bits) (bvule j stop)))",
            first_exit="(and full (xor taken (= j stop)))",
            continue_block="(and full (xor (= bits #x00) (= stop count)))",
            exhaustion="""(and full (= bits #x00)
                              (xor (= next (bvadd last block)) (= (bvadd i lanes) n)))""",
            without_first_branch="""(and full (= stop #x00) (= j #x01)
                                          (reaches (bvand bits #xfe)))""")
    solver = Solver()
    result = {}
    try:
        for name,expr in claims.items():
            query = (domain + f"(assert {expr}) (check-sat)").encode()
            result[name] = solver.run(solver.ctx,query).decode().strip()
            assert result[name]==("sat" if name.startswith("without_") else "unsat"),(name,result)
    finally:
        solver.close()
    return result


def guest(data,sites):
    g = blocks.Guest(data)
    pages = {x & ~4095 for _,a,b,h,m in sites.values() for x in (a,b,h,m)}
    mapped = {lo for lo,hi,perm in g.uc.mem_regions()}
    for pc in sorted(pages):
        if B+pc not in mapped:
            g.uc.mem_map(B+pc,4096,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
            g.uc.mem_write(B+pc,bytes(data[pc:pc+4096]))
    g.trace = []
    def observe(vm,kind,addr,size,value,events):
        events.append((kind,addr,size))
    g.uc.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,observe,g.trace)
    g.uc.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,observe,g.trace)
    return g


def run(g,state,base,values):
    g.uc.mem_write(base,values)
    g.trace.clear()
    try:
        stop = g.run(state)
    except RuntimeError as exc:
        assert isinstance(exc.__cause__,uc.UcError) and exc.__cause__.errno==uc.UC_ERR_READ_UNMAPPED
        return None, list(g.trace), {}
    return stop, list(g.trace), {k:g.uc.reg_read(reg) for k,reg in REG.items()}


def cases():
    # Exercise every position, exhausted tails, duplicates and unaligned rows.
    for n in (1,2,3,4,5,6,7,8,9,15,16,17,23,24,25,31,32,33):
        for hit in range(-1,n):
            yield n,n,hit,0
    for n in (8,19,64,129,257):
        for pad in range(1,5):
            for hit in (-1,0,n//2,n-1):
                yield n,n,hit,pad
    # An inaccessible future page is irrelevant to an earlier hit.
    for n in (17,0x7fffffff):
        for readable in range(17):
            yield n,readable,-1,0
            if readable:
                yield n,readable,readable-1,0


def clobber_flags(restore):
    """Replace LEA by an equal-size ADD, preserving the limit but losing CMP flags."""
    assert restore.mnemonic=="lea" and restore.size==4
    assert restore.bytes[0] in (0x48,0x4d) and restore.bytes[1]==0x8d
    return bytes([restore.bytes[0]&0x49,0x83,0xc0|(restore.bytes[2]&7),restore.bytes[3]])


def negatives(stock,new,scans,*,precise=False):
    changed = bytearray(new)
    mutations = {}
    dynamic = {}
    for name,site in scans.items():
        start = search.Reader(dis,new,site[1]).target("jmp")
        seq = list(dis.disasm(new[start:start+256],start))
        stop = next(i for i in seq if i.mnemonic=="jmp" and i.operands[0].imm==site[3])
        code = [i for i in seq if i.address<stop.address]
        checks = [i for i in code if i.mnemonic=="cmp" and "ptr [" in i.op_str]
        back = next(i for i in code if i.mnemonic=="jbe")
        backstop = next(i for i in code if i.mnemonic=="jb")
        restore = code[-1]
        assert len(checks) in (5, 9)
        wrong = clobber_flags(restore)
        # Replace a word/dword CMP by a byte CMP in the same addressing mode.
        byte_op = checks[2].address + checks[2].modrm_offset - 1
        narrow = {0x39:0x38,0x81:0x80,0x83:0x80}[new[byte_op]]
        flips = [back.address,backstop.address,checks[-3].address+checks[-3].disp_offset,
                 checks[1].address+checks[1].size-1,code[-3].address+code[-3].size-1]
        damage = {pc:bytes([new[pc]^1]) for pc in flips}
        damage[byte_op] = bytes([narrow])
        dynamic[restore.address] = damage[restore.address] = wrong
        if precise:
            # Fall through on a first-lane hit. On a hit in lane 3 this
            # edit is inert, isolating the flag mutation at the final LEA.
            first = code[code.index(checks[0])+1]
            assert first.mnemonic=="je" and first.imm_size in (1,4)
            pc = first.address+first.imm_offset
            dynamic[pc] = damage[pc] = bytes(first.imm_size)
        for pc,change in damage.items():
            changed[pc:pc+len(change)] = change
            try:
                search.verify(dis,stock,changed,site,precise=precise)
            except search.InvalidSearch:
                pass
            else:
                raise AssertionError((name,hex(pc),"accepted damaged loop"))
            changed[pc:pc+len(change)] = new[pc:pc+len(change)]
        mutations[name] = list(map(hex,damage))
    for pc,wrong in dynamic.items():
        changed[pc:pc+len(wrong)] = wrong
    return guest(bytes(changed),scans),mutations


def verify(stock,new,*,precise=False):
    """The v13 caller pins the product hash. Report the measured digest here."""
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    digest = build.digest(new)
    assert build.digest(stock)==ORIGINAL and (precise or digest==V12U)
    scans = build.PRECISE_SCANS if precise else build.SERIAL_SCANS
    assert len(scans)==(36 if precise else 20)
    if precise:
        assert scans==build.SERIAL_SCANS | {name:build.SITES[name] for name in blocks.ARG}
    loops = {site[1]:search.verify(dis,stock,new,site,precise=precise) for site in scans.values()}
    assert len(loops)==len(scans)
    report, proofs = scalar_sites(stock, new, scans, loops, precise=precise)
    assert set(proofs)=={"2/1","4/1","4/4"} and report.keys()==scans.keys()
    edges = entries(stock, new, scans, loops, precise=precise)
    return dict(stock=ORIGINAL,candidate=digest,sites=report,bounds=proofs,direct_entries=edges,scope=__doc__.strip())


def scalar_sites(stock, new, scans, loops, *, precise):
    """Exercise just the decoded scalar sites, including both dynamic controls."""
    if precise:
        elf = ELFFile(io.BytesIO(new))
        sections = [elf.get_section_by_name(name) for name in (".text.sre",".text.aya")]
    reference,trial = guest(stock,scans),guest(new,scans)
    altered,mutations = negatives(stock,new,scans,precise=precise)
    rng = random.Random(27144646)
    report,proofs = {},{}
    for name,site in scans.items():
        _,entry,_,found,absent = site
        loop = loops[entry]
        for g in (reference,trial,altered):
            g.enter = B+entry
            g.exits = [B+found,B+absent]
            g.uc.ctl_set_exits(g.exits)
        cmp = next(dis.disasm(stock[entry:entry+15],entry))
        src,needle = cmp.operands
        width = src.size
        shape = f"{width}/{loop.step}"
        if loop.lanes != 8:
            shape += f"/{loop.lanes}"
        if shape not in proofs:
            proofs[shape] = bounds(width,loop.step,precise=precise,lanes=loop.lanes)
        completed = faulted = flags = early = 0
        for n,readable,hit,pad in cases():
            state = blocks.registers(rng)
            state["eflags"] |= rng.getrandbits(12)&0x8d5
            if needle.type == X86_OP_REG:
                key = state[contracts.register(loop.key)]&((1<<(width*8))-1)
            else:
                key = needle.imm
            base = END-pad-readable*width
            state.update({loop.base:base,loop.limit:n*loop.step,loop.offset:0})
            values = b"".join((key if hit>=0 and i in (hit,readable-1) else key^1).to_bytes(width,"little")
                              for i in range(readable))
            ordinary = run(reference,state,base,values)
            got = run(trial,state,base,values)
            assert ordinary==got,(name,n,readable,hit,pad)
            stop,trace,regs = got
            reads = readable if hit<0 else hit+1
            expected = [(uc.UC_MEM_READ,base+i*width,width) for i in range(reads)]
            if hit<0 and readable<n:
                assert stop is None and trace==expected+[(uc.UC_MEM_READ_UNMAPPED,END,width)]
                faulted += 1
            else:
                assert stop==(found if hit>=0 else absent) and trace==expected
                # Successful key comparison or equality of the two final
                # cursors. Both set ZF and PF and clear CF, AF, SF and OF.
                expected_state = dict(state,rip=B+stop,eflags=(state["eflags"]&~0x8d5)|0x44)
                expected_state[loop.offset] = (hit if hit>=0 else n)*loop.step
                assert regs==expected_state,(name,n,hit)
                completed += 1
            if n==8 and hit==3 and pad==0:
                wrong = run(altered,state,base,values)
                assert wrong[:2]==got[:2]
                assert [k for k in regs if regs[k]!=wrong[2][k]]==["eflags"]
                flags += 1
            if precise and n==17 and readable==1 and hit==0:
                wrong = run(altered,state,base,values)
                assert wrong==(None,expected+[(uc.UC_MEM_READ_UNMAPPED,END,width)],{})
                early += 1
        assert flags==1 and faulted==34 and completed and early==int(precise)
        report[name] = dict(entry=hex(entry),width=width,step=loop.step,normal=completed,faults=faulted,
                            negative_sites=mutations[name],flags=flags)
        if precise:
            body = search.Reader(dis,new,entry).target("jmp")
            section, = (s.name for s in sections if s["sh_addr"]<=body<s["sh_addr"]+s.data_size)
            report[name].update(body=hex(body),section=section)
            report[name]["early_read"] = early
    return report, proofs


def entries(stock, new, scans, loops, *, precise):
    """Check entries of the entire image, including the other fifteen edits."""
    others = None
    if precise:
        others = {k:s for k,s in build.SITES.items()
                  if k not in scans and k not in ("mark_scale","mark_merge","extract","update_hint")}
        assert len(others)==15
    edges = incoming(stock,scans,loops,others)
    updated = incoming(new,scans,other=others)
    if precise:
        # An immediate byte in the original cap_179 CMP looks like a short
        # branch. It disappears when the CMP is replaced by the redirect.
        embedded = updated.pop("embedded")
        other_embedded = updated.pop("other_embedded")
        assert updated=={k:v for k,v in edges.items() if k not in ("embedded","other_embedded")}
        edges["candidate_other_embedded"] = other_embedded
        for pc in set(embedded)^set(edges["embedded"]):
            assert any(a<=int(pc,16)<b for _,a,b,_,_ in scans.values()),pc
        edges["candidate_embedded"] = embedded
    else:
        assert edges==updated
    return edges


if __name__=="__main__":
    print(json.dumps(verify(*(Path(f).read_bytes() for f in sys.argv[1:])),indent=2))
