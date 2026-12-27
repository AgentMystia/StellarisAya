"""Verify independently assembled piecewise square roots in the v23s layout."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import unpack_from

from capstone.x86_const import X86_OP_MEM
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile
import unicorn as uc

from benchmarks import compact_roots as bench
from patcher import ORIGINAL, V23S, build, piecewise, unwind
from . import blocks, inplace_evidence, layout, linear_roots, mutation_refinement_roots as roots
from . import piecewise_seed as arithmetic, refined_layout, root_flow, serial_vectors
from .root_flow import LOOPS, START, END, require


DIS = linear_roots.DIS
digest = build.digest


def specification(site, mode):
    """Independent decoding contract, including every branch destination."""
    n, _, _, _, _, done = LOOPS[site]
    resume = build.SITES[site][2]
    low = "edi" if site == "root_a" else "ecx"
    high = "ebx" if site == "root_a" else "r10d"
    direct = mode != "seed"
    finish = "jmp @ready" if direct else f"jmp {resume:#x}"
    blocks = {
        "entry": [f"mov rdx, {n}", "cmp rdx, 0x20", "jl @small", f"mov rax, {n}",
                  "shr rax, 0x20"] + ([f"mov {high}, eax"] if direct else []) + ["jne @large"],
        "power": ["mov rsi, rcx"] +
                 (["bsr rcx, rdx", "inc ecx", "shr ecx, 1", "mov eax, 1", "shl eax, cl",
                   "shr rdx, cl", "add rdx, rax", "shr rdx, 1"] if mode == "near" else
                  ["bsr rax, rdx", "shr eax, 1", "lea ecx, [rax + 2]", "shr rdx, cl", "bts edx, eax"]) +
                 ["mov rcx, rsi"],
    }
    if direct:
        blocks["ready"] = ["mov esi, edx", f"mov edx, {high}", f"mov eax, {low}",
                           "div esi", "add rax, rsi"]
        blocks["sum"] = ["mov rdx, rax", "shr rdx, 1", "cmp rdx, rsi", "jl @ready",
                         f"mov {high}, 0xb504f333"]
        if site == "root_c":
            blocks["sum"].append("table")
        blocks["sum"].append(f"jmp {done:#x}")
    else:
        blocks["ready"] = [finish]
    blocks["large"] = ["cmp eax, 2"]
    if mode != "near":
        blocks["large"] += ["je @tangent", "cmp eax, 8", "jae @power"]
        blocks["linear"] = ["shr rdx, 0x12", "add edx, 0x10000", finish]
    else:
        blocks["large"].append("jne @power")
    blocks["tangent"] = ["imul rdx, rdx, 0xa7c5ac5", "shr rdx, 0x2d", "add edx, 0xc350", finish]
    blocks["small"] = ["jae @negative"]
    if direct:
        blocks["small"] += ["cmp edx, 8", "jae @tiny", "lea esi, [rdx + 4]",
                            "lea eax, [rdx + rdx*2 + 0x18]", "shr esi, 2", "shr eax, 3", "jmp @sum"]
    blocks["tiny"] = ([f"xor {high}, {high}"] if direct else []) + [
        "lea eax, [rdx - 0x63]", "imul eax, edx", "mov edx, 0x2d8", "sub edx, eax", "shr edx, 9", finish]
    blocks["negative"] = ["shr rdx, 1", f"jmp {resume:#x}"]
    return blocks


def decode(image, site, mode, start, size, *, expected=None):
    if expected is None:
        expected = specification(site, mode)
    code = list(DIS.disasm(image[start:start+size], start))
    require(len(code) == sum(map(len, expected.values())) and sum(i.size for i in code) == size,
            "partial seed or extra instruction", site)
    positions, flat = {}, []
    for key, ops in expected.items():
        positions[key] = code[len(flat)].address
        flat.extend(ops)
    for i, op in zip(code, flat, strict=True):
        if "@" in op:
            text, label = op.split("@")
            op = text + hex(positions[label])
        if op == "table":
            distance = i.address+i.size-0x3af7618
            op = f"lea r11, [rip - {distance:#x}]"
        actual = (i.mnemonic+" "+i.op_str).strip()
        require(actual == op, "unexpected seed instruction", site, hex(i.address), actual, op)
        require(i.mnemonic == "lea" or all(x.type != X86_OP_MEM for x in i.operands),
                "data operand", site, hex(i.address))
    return positions, code


def pages(elf):
    return [(s["p_offset"], s["p_vaddr"], s["p_flags"], (s["p_memsz"]+4095)//4096)
            for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def appended_frames(candidate, original, elf, sites, old, new, previous):
    """Check the new DIV and BTS bodies without extending the old opcode list.

    All opcodes, registers and transfers of these three bodies are
    enumerated separately by decode(). Check CFI at every byte here.
    """
    section = elf.get_section_by_name(".eh_frame.sre")
    require(section["sh_addr"] == unwind.META and section["sh_flags"] == 2 and
            section["sh_addr"]+section.data_size == elf.get_section_by_name(".eh_frame_hdr")["sh_addr"],
            "metadata placement")
    table = CallFrameInfo(BytesIO(section.data()), section.data_size, unwind.META,
                          elf.get_dwarf_info().structs, for_eh_frame=True)
    base, native = unwind._info(original)
    parent = native._parse_entry_at(dict(old)[START]-base)
    require(parent["initial_location"] == START and START+parent["address_range"] == END, "root frame")
    entries = dict(new[-3:])
    pos = unwind.FAST+previous
    frames = {}
    for site in LOOPS:
        _, a, b, resume, done = sites[site]
        dst = roots.redirect(candidate, a, b)
        require(dst == (pos+31) & ~31 and dst in entries, "new block alignment", site)
        padding = list(DIS.disasm(candidate[pos:dst], pos))
        require(sum(i.size for i in padding) == dst-pos and all(i.mnemonic == "nop" for i in padding),
                "extra code before block", site)
        fde = table._parse_entry_at(entries[dst]-unwind.META)
        require(isinstance(fde, FDE) and fde["initial_location"] == dst and
                fde.cie["return_address_register"] == 16 and fde.lsda_pointer is None,
                "unsupported seed FDE", site)
        pos = dst+fde["address_range"]
        roots.rx(elf, dst, pos)
        rule = unwind._state(parent, a)
        require(all(unwind._state(parent, p) == rule for p in (resume, done)) and
                all(unwind._state(fde, p) == rule for p in range(dst, pos)), "frame rule", site)
        frames[site] = dict(start=dst, size=pos-dst)
    require(pos == unwind.FAST+elf.get_section_by_name(".text.aya").data_size,
            "extra executable tail")
    return frames


def shape(raw, baseline, candidate, record, *, incoming=False):
    """Remove just the inherited local edits before auditing _emit's output."""
    mode = record["mode"]
    require(__debug__ and mode in piecewise.MODES and digest(raw) == record["original"] == ORIGINAL
            and digest(baseline) == record["base"] == V23S and digest(candidate) == record["sha256"],
            "unsupported images")
    sites, active, options = piecewise.selection(mode)
    parent = bytearray(candidate)
    for _, a, b, *_ in piecewise.STATIC.values():
        require(candidate[a:b] == baseline[a:b], "changed inherited edit", hex(a))
        parent[a:b] = raw[a:b]
    parent = bytes(parent)
    intervals = inplace_evidence.identity(parent, candidate, piecewise.STATIC)
    require(record["fixed"] == [dict(name=k, start=int(v["start"], 16), end=int(v["stop"], 16),
            old_sha=v["old"], new_sha=v["new"]) for k, v in intervals.items()], "fixed edits")
    manifest = record["parent_layout"]
    require(set(manifest["features"]) == active and set(manifest["options"]) == options,
            "wrong assembly flags")
    original, elf, old, new, special, allowed = layout.verify_image(raw, parent, manifest, 8192)
    layout.verify_regions(raw, parent, manifest, sites, special, allowed)
    base = ELFFile(BytesIO(baseline))
    index = unwind.index(base)
    require(pages(elf) == pages(base) and new[:len(index)] == index and len(new) == len(index)+3,
            "changed mapped pages or old frame index")
    fast = base.get_section_by_name(".text.aya")
    previous = fast.data_size
    inherited = {k:v for k, v in sites.items() if k not in LOOPS}
    require(all(candidate[a:b] == baseline[a:b] for _, a, b, *_ in inherited.values()),
            "old redirects changed")
    refined_layout.frame_rules(raw, baseline, original, base, inherited, old, index)
    frames = appended_frames(candidate, original, elf, sites, old, new, previous)
    require(fast.data() == candidate[unwind.FAST:unwind.FAST+previous] and
            base.get_section_by_name(".text.sre").data() == elf.get_section_by_name(".text.sre").data(),
            "moved or modified previous fast code")
    old_meta = base.get_section_by_name(".eh_frame.sre").data()
    new_meta = elf.get_section_by_name(".eh_frame.sre").data()
    cutoff = new[len(index)][1]-unwind.META
    require(old_meta[:cutoff] == new_meta[:cutoff] and not any(old_meta[cutoff:]),
            "old frame contents changed")
    for _, pointer in index[len(old):]:
        p = pointer-unwind.META
        stop = p+4+unpack_from("<I", old_meta, p)[0]
        require(old_meta[p:stop] == new_meta[p:stop], "old FDE changed", hex(pointer))

    expected = bytearray(raw[START:END])
    redirects, details = {}, {}
    for site in LOOPS:
        linear_roots.original(raw, site)
        _, start, end, resume, _ = sites[site]
        require(end == resume == start+6, "bad continuation", site)
        dst = redirects[start] = roots.redirect(candidate, start, end)
        expected[start-START:end-START] = candidate[start:end]
        item = frames[site]
        require(dst >= unwind.FAST+previous and dst == item["start"], "not an appended block", site)
        positions, code = decode(candidate, site, mode, dst, item["size"])
        divs = [i.address for i in code if i.mnemonic == "div"]
        require(len(divs) == int(mode != "seed"), "unexpected division", site)
        details[site] = dict(start=dst, size=item["size"], positions=positions,
                             short=divs[0] if divs else None, instructions=len(code))
    require(candidate[START:END] == expected, "other change to coordinate parent")
    require({a for a, _ in new[len(index):]} == set(redirects.values()), "new frames not bound")
    root_flow.check_entry(DIS, raw, original, unwind, sites, {})
    root_flow.check_entry(DIS, candidate, elf, unwind, sites, redirects)
    result = dict(roots=details, old_frames=len(index), new_frames=len(new),
                  unchanged_fast_bytes=previous, fast_bytes=manifest["fast"]["size"],
                  unchanged_local_sites=len(piecewise.STATIC), pages=pages(elf))
    if incoming:
        protected = {s: sites[s] for s in LOOPS}
        result["incoming"] = {k: serial_vectors.incoming(data, {}, other=protected)
                              for k, data in (("stock", raw), ("final", candidate))}
    return result


def calculate(n, mode):
    if n < 2 or n >= roots.SIGN:
        return bench.calculate(n, "stock")
    if n < 8 and mode != "seed":
        return (n+4)//4, 0
    r, limit = bench.calculate(n, "v9")
    chosen, linear = arithmetic.seed(n, mode), linear_roots.seed(n)
    require(r <= chosen <= linear <= n//2, "estimate", mode, n)
    for count in range(1, limit+1):
        following = (chosen+n//chosen)//2
        if following >= chosen:
            require(chosen == r, "wrong terminal value", n)
            return r, count
        chosen = following
    raise ValueError("more divisions than v9", mode, n)


def samples():
    values = set(roots.examples()) | set(range(65))
    for center in (1 << 18, 100000**2, *(v << 32 for v in range(1, 9))):
        values.update(range(center-4, center+5))
    return sorted(values)


def instruction_count(n, mode):
    """A/B count for 2 <= n < 2^63, including both entry branches."""
    require(2 <= n < roots.SIGN, "positive nontrivial input")
    h = n >> 32
    old_width = 15 if h else 16
    if mode in ("stock", "v9"):
        return (6 if mode == "stock" else 19) + old_width*bench.calculate(n, mode)[1]
    d = calculate(n, mode)[1]
    if mode == "seed":
        prefix = 15 if n < 32 else 19 if not h else 17 if h == 2 else 18 if h < 8 else 23
        return prefix + old_width*d
    if n < 32:
        return 20 if n < 8 else 27
    if h == 2:
        return 18+9*d
    if mode == "near":
        return (24 if h else 22)+9*d
    return (23 if h >= 8 else 19)+9*d


def trace(image, mode):
    """Check dynamic instruction counts without clocks or instruction costs."""
    cases = (0, 1, 2, 3, 4, 6, 7, 8, 9, 15, 16, 24, 25, 31, 32, 128, 257, 1 << 18,
             (1 << 32)-1, 1 << 32, 2 << 32, 100000**2, 10090805209, (3 << 32)-1,
             3 << 32, 4 << 32, 7 << 32, 8 << 32, 1 << 40, 1 << 62,
             roots.SIGN-1, roots.SIGN, roots.MASK-1)
    rows = {}
    for site, (reg, *_) in LOOPS.items():
        guest = roots.Run(image, site)
        visits = []
        guest.vm.hook_add(uc.UC_HOOK_CODE, lambda vm, pc, size, user: visits.append(pc))
        for n in cases:
            visits.clear()
            guest.run(blocks.registers(Random(bench.SEED)) | {reg: n})
            if 2 <= n < roots.SIGN and mode != "linear":
                expected = instruction_count(n, mode) + int(site == "root_c")
                require(len(visits) == expected, "instruction count", site, n, mode,
                        len(visits), expected)
            rows.setdefault(str(n), []).append(len(visits))
    return rows


class Probe(roots.Run):
    """Count both stock widths plus the optional external unsigned division."""
    def __init__(self, image, site, detail):
        super().__init__(image, site, iteration_pc=LOOPS[site][3]+5)
        for addr in (bench.SHORT[site], detail["short"]):
            if addr is not None:
                root_flow.take(DIS, image, addr, "div esi")
                self.vm.hook_add(uc.UC_HOOK_CODE, self.short_div, begin=blocks.B+addr, end=blocks.B+addr)

    def short_div(self, *_):
        self.short_count += 1

    def run(self, state):
        self.short_count = 0
        return super().run(state)


def compare(raw, image, mode, details, values):
    results = {}
    counts = {}
    for site, (reg, _, _, _, _, _) in LOOPS.items():
        rng = Random(bench.SEED)
        old, trial = roots.Run(raw, site), Probe(image, site, details[site])
        faults, less, same, peak = 0, 0, 0, 0
        for n in values:
            state = blocks.registers(rng) | {reg: n}
            state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
            a, b = old.run(state), trial.run(state)
            require(a == b and old.faults == trial.faults, "register state", site, n)
            result, steps = calculate(n, mode)
            require((result is None) == bool(trial.faults) and
                    (result is None or b["rsi"] == result), "independent answer", site, n)
            widths = (trial.short_count, trial.iterations)
            short = n < (arithmetic.HIGH if mode == "seed" else roots.SIGN)
            require(widths == ((steps, 0) if short else (0, steps)), "wrong division width", site, n)
            require(counts.setdefault(n, widths) == widths, "inconsistent site", site, n)
            require(old.iterations == bench.calculate(n, "stock")[1] >= steps, "rounds", site, n)
            v9 = bench.calculate(n, "v9")[1]
            require(steps <= v9, "more divisions", site, n)
            faults += int(bool(trial.faults))
            less += int(steps < v9)
            same += int(steps == v9)
            if n < roots.SIGN:
                peak = max(peak, steps)
        results[site] = dict(inputs=len(values), exceptions=faults, fewer_than_v9=less,
                             same_as_v9=same, maximum_positive_seen=peak)
    return results, counts


def controls(raw, image, mode, details):
    """Corrupt one instruction at a time inside the guest, never the file."""
    output = {}
    for site, (reg, _, _, _, _, _) in LOOPS.items():
        row = details[site]
        positions, ins = decode(image, site, mode, row["start"], row["size"])
        instructions = {i.address: i for i in ins}
        tiny = next(i for i in ins if i.op_str == "edx, 0x2d8")
        middle = instructions[positions["tangent"]]
        shift = next(i for i in ins if i.op_str == "rdx, cl")
        mutations = [
            ("tiny", 9, tiny.address+tiny.imm_offset, (720).to_bytes(4, "little")),
            ("middle", 100000**2, middle.address+middle.imm_offset, (175921860).to_bytes(4, "little")),
            ("power", 3 << 39, shift.address, b"\x90"),
            ("negative", roots.SIGN, positions["negative"], b"\x90"),
        ]
        if mode != "seed":
            copy = next(i for i in ins if i.mnemonic == "mov" and i.op_str in ("edx, ebx", "edx, r10d"))
            direct = next(i for i in ins if i.mnemonic == "lea" and i.op_str.startswith("eax, [rdx + rdx"))
            mutations.append(("tiny sum", 3, direct.address+direct.disp_offset, b"\x16"))
            mutations.append(("dividend", (1 << 32)+1, copy.address,
                              bytes.fromhex("31 d2").ljust(copy.size, b"\x90")))
        original = roots.Run(raw, site)
        for kind, n, address, wrong in mutations:
            state = blocks.registers(Random(bench.SEED)) | {reg: n}
            guest = Probe(image, site, row)
            guest.vm.mem_write(blocks.B+address, wrong)
            left, right = original.run(state), guest.run(state)
            changed = [k for k in left if left[k] != right[k]]
            require(changed, "unobserved mutation", kind, site)
            output[site+"/"+kind] = dict(n=n, changed=changed)
        if mode != "seed":
            # Using ADD EAX,ESI would truncate a legitimate 33-bit sum.
            # The following iteration faults at the external DIV while
            # the stock program returns an ordinary positive result.
            add, = [i for i in ins if i.mnemonic == "add" and i.op_str == "rax, rsi"]
            state = blocks.registers(Random(bench.SEED)) | {reg: 1 << 62}
            require(original.run(state)["rsi"] == 1 << 31, "high terminal")
            guest = Probe(image, site, row)
            guest.vm.mem_write(blocks.B+add.address, b"\x90")
            try:
                guest.run(state)
            except ValueError as error:
                require(error.args[0] == "unexpected exit" and guest.faults == [0] and
                        guest.vm.reg_read(blocks.REG["rip"]) == blocks.B+row["short"],
                        "wrong truncation witness", site)
            else:
                raise ValueError("missing truncation failure", site)
            output[site+"/sum"] = dict(n=1 << 62, unexpected_fault=hex(row["short"]))
    return output


def verify(raw, baseline, image, record, *, full=False):
    checked = shape(raw, baseline, image, record, incoming=full)
    mode = record["mode"]
    values = samples()
    if full:
        from .tangent_faults import witnesses
        norm, history = bench.history(raw)
        rows = bench.datasets(norm)
        values = sorted(set(values) | set(witnesses()) | {x for seq, _ in rows.values() for x in seq})
    stats, counts = compare(raw, image, mode, checked["roots"], values)
    result = dict(mode=mode, original=ORIGINAL, base=V23S, candidate=digest(image),
                  layout=checked, math=arithmetic.proof(), vectors=stats,
                  controls=controls(raw, image, mode, checked["roots"]))
    if full:
        result.update(history=history, cases=bench.table(rows, {mode: counts})[1])
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--full", action="store_true")
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    cli.add_argument("--base", type=Path, default=piecewise.BASE)
    args = cli.parse_args()
    product = (args.directory/"stellaris").read_bytes()
    manifest = json.loads((args.directory/"manifest.json").read_bytes())
    receipt = verify(args.stock.read_bytes(), args.base.read_bytes(), product, manifest, full=args.full)
    with (args.directory/("full.json" if args.full else "proof.json")).open("x") as stream:
        stream.write(json.dumps(receipt, indent=1, sort_keys=True)+"\n")
    print(receipt["mode"], receipt["candidate"], receipt["vectors"])
