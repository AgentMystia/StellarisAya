"""Direct stock-to-product checks for the in-place Motion implementation."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import iter_unpack, unpack_from
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile
from benchmarks import trig_compatibility as angles, trig_proof, trig_wave as wave
from patcher import ORIGINAL, angle_product, inplace, motion_local
from . import (blocks, fixed_predicates, inplace_closure as flow, linear_roots,
               fourth_cases, fourth_native, fourth_paths as d, motion_review,
               mutation_refinement_roots as descent, serial_vectors, tangent_faults)
from .root_flow import LOOPS, START, END, require, take


DIS = linear_roots.DIS
M, D, H = 21, 1 << 22, 49933
LOW, HIGH = (D+M-1)//M, (descent.SIGN-1)//M
SITES = {**inplace.ROOTS, **motion_local.FOURTH, "wave": ("wave", wave.START, wave.STOP, 0, 0)}


def fourth(stock, image):
    """Check D, its alignment slot and both sides of E's unmodified jump."""
    require(take(DIS, stock, d.START, "cmp rdi, 2", f"jb {d.SMALL:#x}", "mov rdx, rdi",
                 "shr rdx, 1", f"jmp {d.RETRY:#x}", "nop dword ptr [rax]") == d.WIDE,
            "D entry")
    require(take(DIS, stock, d.WIDE, "mov rax, rdi", "cqo", "idiv rsi", "add rax, rsi",
                 "mov rdx, rax", "shr rdx, 0x3f", "add rdx, rax", "sar rdx, 1",
                 "cmp rdx, rsi", f"jge {d.EXIT:#x}") == d.RETRY, "D division")
    require(take(DIS, stock, d.RETRY, "mov rsi, rdx", "mov rax, rdi", "or rax, rdx",
                 "shr rax, 0x20", f"jne {d.WIDE:#x}", "mov eax, edi", "xor edx, edx",
                 "div esi", "jmp 0x1c2ba18") == d.END, "D width")
    take(DIS, stock, d.SMALL, "mov rsi, rdi", "test rsi, rsi")
    require(take(DIS, image, 0x1c2ba54, "jmp 0x1c2ba81") == 0x1c2ba56,
            "E must skip the alignment slot")
    require(take(DIS, image, d.START, "cmp rdi, 2", f"jb {d.SMALL:#x}", "mov rsi, rdi",
                 "shr rsi, 1", "imul rax, rdi, 0x15", "jno 0x1c2ba37") == d.WIDE, "D multiply")
    require(take(DIS, image, d.WIDE, "mov rax, rdi", "cqo", "idiv rsi", "add rax, rsi",
                 "mov rdx, rax", "jns 0x1c2ba23", "inc rdx", "sar rdx, 1", "cmp rdx, rsi",
                 f"jge {d.EXIT:#x}", "mov rsi, rdx", "or rdx, rdi", "shr rdx, 0x20",
                 f"jmp {d.WIDE:#x}") == 0x1c2ba37, "D recurrence")
    require(take(DIS, image, 0x1c2ba37, "sar rax, 0x16", f"js {d.WIDE:#x}",
                 f"je {d.WIDE:#x}", "jmp 0x1c2ba56", "nop", "nop", "nop") == d.END,
            "D seed guard")
    require(take(DIS, image, 0x1c2ba56, f"lea rsi, [rax + {H:#x}]", f"jmp {d.WIDE:#x}",
                 "nop") == 0x1c2ba60, "D seed value")


def digest(data):
    return sha256(data).hexdigest()


def arithmetic():
    """Tie the signed product and its flags to an unbounded integer seed."""
    answers = {}
    solver = fixed_predicates.Solver()

    def check(name, logic, query, wanted="unsat"):
        script = f"(reset)(set-logic {logic})(set-option :timeout 10000){query}(check-sat)"
        result = solver.run(solver.ctx, script.encode()).decode().strip()
        require(result == wanted, name, result)
        answers[name] = result

    try:
        word = f"""
        (declare-const n (_ BitVec 64))
        (define-fun p () (_ BitVec 128) (bvmul ((_ sign_extend 64) n) (_ bv{M} 128)))
        (define-fun lo () (_ BitVec 64) ((_ extract 63 0) p))
        (define-fun of () Bool (distinct p ((_ sign_extend 64) lo)))
        (define-fun q () (_ BitVec 64) (bvlshr lo (_ bv22 64)))
        (define-fun b () (_ BitVec 64) (bvashr lo (_ bv22 64)))
        (define-fun a_ok () Bool (and (= ((_ extract 63 63) n) #b0)
                                     (not of) (distinct q (_ bv0 64))))
        (define-fun bc_ok () Bool (and (not of) (bvsgt b (_ bv0 64))))
        (define-fun active () Bool (and (bvuge n (_ bv{LOW} 64)) (bvule n (_ bv{HIGH} 64))))
        (define-fun seed () (_ BitVec 64) (bvadd q (_ bv{H} 64)))"""
        check("product and branch flags", "QF_BV", word + """
        (assert (or (distinct a_ok active) (distinct bc_ok active)
                    (and active (or (distinct b q) (bvult seed q)
                        (distinct ((_ zero_extend 64) q) (bvlshr p (_ bv22 128)))))))""")
        check("signed half", "QF_BV", """
        (declare-const s (_ BitVec 64))
        (assert (distinct (ite (bvslt s (_ bv0 64)) (bvadd s (_ bv1 64)) s)
                          (bvadd s (bvlshr s (_ bv63 64)))))""")
        # Complete a square. The nonnegative residual is independent of n.
        gap = 4*M*H-D
        require(gap >= 0 and 4*M*(H-1) < D, "constant not minimal")
        check("square identity", "QF_NIA", f"""
        (declare-const n Int) (declare-const r Int)
        (define-fun x () Int (- (* {2*M} r) {D}))
        (assert (distinct (* {4*M} (- (+ (* {M} n) {H*D}) (* r {D})))
                          (+ (* x x) (* {4*M*M} (- n (* r r))) {gap*D})))""")
        check("lower bound", "QF_NIA", f"""
        (declare-const n Int) (declare-const r Int) (declare-const q Int)
        (assert (and (<= (* r r) n) (<= (* {D} q) (* {M} n))
                     (< (* {M} n) (* {D} (+ q 1))) (< (+ q {H}) r)))""")
        check("upper bound and width", "QF_LIA", f"""
        (declare-const n Int) (declare-const q Int)
        (assert (and (<= {LOW} n {HIGH}) (<= (* {D} q) (* {M} n))
                     (< (* {M} n) (* {D} (+ q 1)))
                     (or (> (* 2 (+ q {H})) n) (>= (+ q {H}) {descent.SIGN}))))""")
        # The positive successor is nondecreasing for y >= r+1. Its
        # integer form is floor((y + n/y)/2). This lemma covers adjacent y.
        check("ordered nonterminal steps", "QF_NIA", """
        (declare-const n Int) (declare-const y Int)
        (assert (and (>= y 1) (< n (* y y))
          (> (* (+ (* y y) n) (+ y 1)) (* (+ (* (+ y 1) (+ y 1)) n) y))))""")
    finally:
        solver.close()
    return dict(queries=answers, low=LOW, high=HIGH, square_gap=gap, descent=descent.induction())


def linked(image, site):
    reg, start, bypass, div, _, end = LOOPS[site]
    limit = inplace.ROOTS[site][2]
    # Check every byte from CMP through both exits. In particular the
    # original divisor, dividend, status flags and IDIV address are live
    # at a possible synchronous exception on the signed back edge.
    p = take(DIS, image, div, f"mov rax, {reg}", "cqo")
    require(p == div+5, "IDIV address")
    p = take(DIS, image, p, "idiv rsi", "add rax, rsi", "mov rdx, rax")
    tail = take(DIS, image, p, f"jns {p+5:#x}", "inc rdx", "sar rdx, 1", "cmp rdx, rsi",
                f"jge {end:#x}", "mov rsi, rdx", f"or rdx, {reg}", "shr rdx, 0x20", f"jmp {div:#x}")
    mul = [f"imul rax, {reg}, {M:#x}", f"jo {div:#x}"]
    if site == "root_a":
        stop = take(DIS, image, start, "mov ebx, 0xb504f333", "mov rsi, rdi", "cmp rdi, 2",
                    f"jb {end:#x}", "shr rsi, 1", f"jno {tail:#x}")
        tail = take(DIS, image, tail, *mul, "shr rax, 0x16")
    else:
        table = ["lea r11, [rip + 0x1eca9b0]"] if site == "root_c" else []
        stop = take(DIS, image, start, "cmp rcx, 2", f"jb {bypass:#x}", *table,
                    "mov r10d, 0xb504f333", "mov rsi, rcx", "shr rsi, 1", *mul,
                    "sar rax, 0x16", f"jns {tail:#x}")
    require(stop == div, "dividend entry")
    stop = take(DIS, image, tail, f"je {div:#x}", f"lea rsi, [rax + {H:#x}]", f"jmp {div:#x}")
    require(stop <= limit and image[stop:limit] == b"\x90"*(limit-stop), "root padding")


def shape(stock, image):
    require(__debug__ and digest(stock) == ORIGINAL, "Linux build 27144646 required")
    require(len(stock) == len(image), "file size")
    changes = {}
    cursor = 0
    for name, (_, a, b, *_) in sorted(SITES.items(), key=lambda x: x[1][1]):
        require(cursor <= a < b and stock[cursor:a] == image[cursor:a], "outside edits", name)
        changes[name] = sum(x != y for x,y in zip(stock[a:b], image[a:b], strict=True))
        if name == "wave":
            require(digest(stock[a:b]) == angle_product.ORIGIN and
                    digest(image[a:b]) == angle_product.WAVE, "Wave identity")
        elif name in inplace.ROOTS:
            linear_roots.original(stock, name)
            linked(image, name)
        cursor = b
    require(stock[cursor:] == image[cursor:], "trailing change")
    fourth(stock, image)
    return changes


def vectors(stock, image):
    counts = descent.vectors(stock, image, iteration_pcs={k:v[3] for k,v in LOOPS.items()})
    extra = {n & descent.MASK for limit in (LOW, HIGH, -HIGH, 99950**2, 100550**2,
                                            2*100453**2, 99864**2)
             for n in range(limit-3, limit+4)}
    rng = Random(27144646)
    controls = {}
    for name, (reg, start, _, pc, _, _) in LOOPS.items():
        old, new = descent.Run(stock, name), descent.Run(image, name, iteration_pc=pc)
        for n in sorted(extra):
            state = blocks.registers(rng) | {reg: n}
            require(old.run(state) == new.run(state) and old.iterations >= new.iterations,
                    "boundary", name, n)
        # A constant just one unit smaller underestimates a real square.
        # Require the intact original to distinguish it at the first join.
        limit = SITES[name][2]
        at, = [i.address+i.size-4 for i in DIS.disasm(image[start:limit], start)
               if i.mnemonic == "lea" and i.op_str.startswith("rsi,")]
        damaged = bytearray(image)
        damaged[at:at+4] = (H-1).to_bytes(4, "little")
        bad = descent.Run(bytes(damaged), name, iteration_pc=pc)
        state = blocks.registers(rng) | {reg: 99864**2}
        expect, got = old.run(state), bad.run(state)
        require(expect["rsi"] == 99864 and got["rsi"] == 99863, "missed root control")
        controls[name] = dict(input=state[reg], stock=expect["rsi"], altered=got["rsi"])
    old, new = fourth_cases.machine(stock), fourth_cases.machine(image)
    dvalues = extra | set(descent.examples()) | set(tangent_faults.witnesses())
    for n in sorted(dvalues):
        state = blocks.registers(rng) | {"rdi": n}
        require(old.run(state) == new.run(state) and old.faults == new.faults, "D state", n)
    return dict(samples=counts, extra_per_site=len(extra), fourth=len(dvalues), controls=controls)


def random_roots(stock, image, count, seed):
    """Additional verify --count cases per site, including signed exceptions."""
    require(count >= 0 and digest(stock) == ORIGINAL and digest(image) == motion_local.PRODUCT,
            "unexpected image or count")
    rng = Random(seed)
    checked = 0
    for name, (reg, _, _, pc, _, _) in {**LOOPS, "root_d": d.SITE}.items():
        if name == "root_d":
            old, new = fourth_cases.machine(stock), fourth_cases.machine(image)
        else:
            old, new = descent.Run(stock, name), descent.Run(image, name, iteration_pc=pc)
        for i in range(count):
            # Sample the entire word, the active seed range, achievable angle
            # sums and near-square boundaries. No game memory is required.
            if i % 4 == 0:
                n = rng.getrandbits(64)
            elif i % 4 == 1:
                n = rng.randint(LOW, HIGH)
            elif i % 4 == 2:
                n = motion_review.band_trig.pair(rng.getrandbits(64), rng.getrandbits(64))
            else:
                n = (rng.getrandbits(32)**2 + rng.randint(-1,1)) & descent.MASK
            state = blocks.registers(rng) | {reg: n}
            require(old.run(state) == new.run(state) and old.faults == new.faults,
                    "different root state", name, seed, i, n)
            checked += 1
    return checked


def fourth_entries(image, *, original):
    """D's only nonlocal entry stays the initial comparison, E stays disjoint."""
    from capstone import CS_GRP_CALL, CS_GRP_JUMP
    from capstone.x86_const import X86_OP_IMM
    from patcher import unwind
    elf = ELFFile(BytesIO(image))
    addr, info = unwind._info(elf)
    frame = info._parse_entry_at(dict(unwind.index(elf))[START]-addr)
    common = unwind._state(frame, d.START)
    for _, lo, hi, *_ in motion_local.FOURTH.values():
        require(all(unwind._state(frame, pc) == common for pc in range(lo,hi)), "D recovery")
    links = []
    for op in DIS.disasm(image[START:END], START):
        if not (op.group(CS_GRP_CALL) or op.group(CS_GRP_JUMP)) or op.operands[0].type != X86_OP_IMM:
            continue
        to = op.operands[0].imm
        if d.START < to < d.END or 0x1c2ba56 <= to < 0x1c2ba60:
            if not (d.START <= op.address < d.END and d.START < to < d.END):
                links.append((op.address, to))
    require(links == ([] if original else [(0x1c2ba3f,0x1c2ba56), (0x1c2ba5d,d.WIDE)]),
            "unexpected cross-entry", links)
    return [(hex(a),hex(b)) for a,b in links]


def whole_entries(image, elf):
    """Protect the three internal cuts of D as well as the ordinary loop bodies.

    The generic frame checker allows transfers to the beginning of a block.
    D's middle and alignment slot have private predecessors. Check them with
    the entire function decoded, including fallthrough and exception targets.
    """
    from .stock_entries import LONG, target
    from patcher import unwind
    from capstone import CS_GRP_CALL

    regions = {name:(start,end) for name, (_,start,end,*_) in SITES.items()}
    regions["wave"] = (wave.ENTRY, wave.STOP)
    valid = {start for name,(start,_) in regions.items() if name != "root_d_seed"}
    edits = {p for a,b in regions.values() for p in range(a,b)}
    denied = edits - valid
    writes = {p-k for p in edits for k in range(8)}
    values = [v["st_value"] for v in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(denied.isdisjoint(values) and elf.header["e_entry"] not in denied, "exported interior")
    for name in (".rela.dyn", ".rela.plt"):
        for p, info, addend in iter_unpack("<QQq", elf.get_section_by_name(name).data()):
            require(p not in writes and values[info >> 32]+addend not in denied, "interior relocation")
    addr, reader = unwind._info(elf)
    index = dict(unwind.index(elf))
    require(denied.isdisjoint(index), "unexpected function entry")
    code = {}
    for start,end in ((START,END),(wave.ENTRY,wave.END)):
        frame = reader._parse_entry_at(index[start]-addr)
        require(all(pc not in denied for pc,_ in flow.landings(image,frame)), "landing in private block")
        ops = list(DIS.disasm(image[start:end], start))
        require(sum(i.size for i in ops) == end-start, "partial frame")
        code.update({i.address:i for i in ops})
        for i in ops:
            if i.group(CS_GRP_CALL):
                require(i.address not in edits and i.address+i.size not in denied, "call in edit")
            if i.address not in edits:
                require(target(i) not in denied, "outside transfer", hex(i.address))
                if i.address+i.size in denied:
                    require(i.mnemonic == "jmp", "outside fallthrough", hex(i.address))
    # Scan even overlapping direct encodings. A match to a private entry
    # must be a verified internal transfer or embedded in a decoded operand.
    inside = {i.address+k for i in code.values() for k in range(1,i.size)}
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not segment["p_flags"] & 1:
            continue
        a = segment["p_vaddr"]
        b = a + segment["p_filesz"]
        require(a == segment["p_offset"], "unexpected executable mapping")
        for match in LONG.finditer(image,a,b):
            pc = match.start()
            end = pc + (5 if image[pc] in (0xe8,0xe9) else 6)
            if end <= b:
                dest = end + unpack_from("<i",image,end-4)[0]
                if dest in denied and pc not in inside:
                    require(pc in edits and pc in code and target(code[pc]) == dest,
                            "unexpected rel32",hex(pc),hex(dest))
            if image[pc] == 0xc7 and pc>a and image[pc-1] == 0x66 and pc+4<=b:
                require(pc+4+unpack_from("<h",image,pc+2)[0] not in denied or pc in inside,
                        "unexpected rel16")
    for lo,hi in regions.values():
        require(lo//4096 == (hi-1)//4096, "new instruction page")
        for pc in range(lo-129,hi+126):
            byte = image[pc]
            if byte == 0xeb or 0x70<=byte<=0x7f or 0xe0<=byte<=0xe3:
                dest = pc+2+unpack_from("<b",image,pc+1)[0]
                if dest in denied and pc not in inside:
                    require(pc in edits and pc in code and target(code[pc]) == dest,
                            "unexpected rel8",hex(pc),hex(dest))


def closures(stock, image, work):
    block = image[wave.START:wave.STOP]
    prior = trig_proof.projection(stock, block)
    results = {}
    for key, data in (("stock", stock), ("candidate", image)):
        elf = ELFFile(BytesIO(data))
        whole_entries(data, elf)
        sites = SITES.copy()
        links = fourth_entries(data, original=key == "stock")
        if key == "candidate":
            # Each inter-block edge enters the first instruction of a cut.
            del sites["root_d"]
            for label, start, stop in (("head",d.START,d.WIDE), ("body",d.WIDE,0x1c2ba37),
                                       ("estimate",0x1c2ba37,d.END)):
                sites[label] = ("local", start, stop, 0, 0)
        protected = dict(sites, wave=("wave", wave.ENTRY, wave.STOP, 0, 0))
        frames = flow.frames(data, sites)
        refs = flow.data_references(data, protected)
        require(refs["actual_rip_operands"] == 0, "code read as data")
        calls = angles.callers(data, elf)
        recovery = angles.unwind_checks(work/key, elf, data)
        direct = serial_vectors.incoming(data, {}, other=protected)
        live = {hex(at):trig_proof.dead_values(data, at) for at in (wave.SECOND, wave.FOURTH, wave.EXIT)}
        require(live == prior["live"], "different suffix after arithmetic")
        results[key] = dict(frames=frames, refs=refs, calls=calls, recovery=recovery, direct=direct,
                            fourth_links=links)
    a,b = results.values()
    require(a["calls"] == b["calls"] and a["recovery"] == b["recovery"], "calling convention")
    for key, frame in a["frames"]["frames"].items():
        for field in ("calls", "landing_pads", "end"):
            require(frame[field] == b["frames"]["frames"][key][field], "continuation", key, field)
    require(linear_roots.frame(stock)[1] == linear_roots.frame(image)[1], "root frames")
    graph = angles.overlay(image[wave.ENTRY:wave.END], [(START, END)])
    return dict(images=results, live=live, graph=graph, angles=trig_proof.arithmetic(),
                symbolic=trig_proof.symbolic(block))


def audit(reference, trial, *, real=False):
    stock, image = reference.read_bytes(), trial.read_bytes()
    changes = shape(stock, image)
    require(digest(image) == motion_local.PRODUCT, "wrong product")
    result = dict(stock=digest(stock), product=digest(image), changed=changes,
                  arithmetic=arithmetic(), roots=vectors(stock, image))
    with TemporaryDirectory() as temp:
        work = Path(temp)
        result["native"] = tangent_faults.audit(work, dict(stock=reference, trial=trial))["contexts"]
        config = SimpleNamespace(PRODUCT=result["product"], PLAN=SimpleNamespace(width=0))
        result["fourth_faults"] = fourth_native.exceptions(work/"fourth", reference, trial, config=config)
        result["layout"] = closures(stock, image, work)
    result["motion"] = motion_review.audit(stock, image, real=real)
    return result


def checked_build(reference, folder):
    """Require the linked bounds and both native programs before publication."""
    from . import motion_period, motion_work

    motion_local.build_from_stock(reference.read_bytes(), folder)
    stock, trial = reference.resolve(), (folder/"stellaris").resolve()
    result = audit(stock, trial)
    result["work"] = motion_work.linked(stock.read_bytes(), trial.read_bytes())
    result["period"] = motion_period.audit(stock, trial)
    proof = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    return result, proof


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("stock", type=Path)
    p.add_argument("trial", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--real", action="store_true")
    args = p.parse_args()
    result = audit(args.stock.resolve(), args.trial.resolve(), real=args.real)
    with args.report.open("x") as out:
        json.dump(result, out, sort_keys=True, indent=1)
        out.write("\n")
    print(result["product"], result["changed"])
