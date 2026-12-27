"""Bind the Motion angle classes to 27144646 helper instructions and actual calls."""
from argparse import ArgumentParser
from collections import Counter
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import packed_roots, unwind
from verification import blocks, inplace_closure, motion_parent as replay, motion_replay as reader
from verification import movement
from verification.register_machine import DIS, code_at
from verification.root_flow import END, LOOPS, START, require, take
from . import band_exact3_bench as exact, band_motion as common, band_trig as model
from .motion_parent import offset, sha, sha_file


HERE = Path(__file__).resolve().parent
MATH = HERE / "band_trig_math.json"
CPP = HERE / "band_trig_native.cpp"
QUARTER = 0x34920b0
SINE = 0x3492320
COSINE = 0x3492460
HELPERS = {"quarter_wave": (QUARTER, 0x3492312), "sine_word": (SINE, 0x34923b9),
           "cosine_word": (COSINE, 0x34924fd)}
INPUT = (SINE+5, COSINE+5)
GATES = dict(a=0x1c2c6c0, b=0x1c2b99d, c=0x1c2cc10)
PRODUCTS = dict(a=0x1c2c6ec, b=0x1c2bb4d, c=0x1c2cc4a)
SOURCES = {"stock": common.SOURCES["stock"],
           "v25ra": common.BUILD / "static-recompile/candidates/v25ra/stellaris",
           "exact3": exact.EXACT3.files["exact3"]}
IMAGES = {"stock": common.IMAGES["stock"], "v25ra": packed_roots.RA.product,
          "exact3": exact.candidate.EXPECTED}


def native(folder, image):
    """Preserve each source RVA, length, flags and direct call target."""
    path = SOURCES["stock"].resolve()
    require(not any(c in str(path) for c in ('"', "\\", "\n")), "literal path")
    original = ELFFile(BytesIO(image))
    base = QUARTER & -4096
    text = ['.section .angle,"ax",@progbits']
    for symbol, (a, b) in HELPERS.items():
        pos = offset(original, a, b, 5)
        require(pos == a, "unmapped original")
        text.extend([f".org {a-base},0xcc", f".global {symbol}", symbol+":",
                     f'.incbin "{path}",{a},{b-a}'])
    text.append('.section .note.GNU-stack,"",@progbits')
    asm, exe = folder/"helpers.S", folder/"angle"
    asm.write_text("\n".join(text)+"\n")
    subprocess.run(["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-no-pie", "-fno-pie", "-Wl,--build-id=none",
                    f"-Wl,--section-start=.angle={base:#x}", CPP, asm, "-o", exe], check=True)
    raw = exe.read_bytes()
    obj = ELFFile(BytesIO(raw))
    for symbol, (a, b) in HELPERS.items():
        label, = obj.get_section_by_name(".symtab").get_symbol_by_name(symbol)
        pos = offset(obj, a, b, 5)
        require(label["st_value"] == a and raw[pos:pos+b-a] == image[a:b], "native bytes", symbol)
    subprocess.run([exe], check=True)
    return dict(program=sha(raw), source=sha_file(CPP), quarter_inputs=model.QUARTER+1,
                pairs=4*model.PERIOD, crossed=model.QUARTER, exit=0)


def fold(image, cosine):
    """Check both raw loads and the exact signed reduction, stack slots and signs."""
    key = "cosine_word" if cosine else "sine_word"
    at, end = HELPERS[key]
    pc = take(DIS, image, at, "push rbx", "sub rsp, 0x10")
    require(pc == INPUT[int(cosine)], "raw angle read")
    front = (["mov rsi, qword ptr [rdi]", f"lea rcx, [rsi + {model.QUARTER:#x}]"] if cosine else
             ["mov rcx, qword ptr [rdi]"])
    pc = take(DIS, image, pc, *front, f"movabs rdx, {model.PIECE:#x}", "mov rax, rcx", "imul rdx",
              "mov rax, rdx", "shr rax, 0x3f", "sar rdx, 0xc", "add rdx, rax",
              f"imul rax, rdx, {model.PERIOD:#x}")
    if cosine:
        pc = take(DIS, image, pc, "sub rcx, rax", "neg rax", "test rcx, rcx",
                  f"lea rbx, [rsi + rax + {model.PERIOD+model.QUARTER:#x}]", "cmovns rbx, rcx")
    else:
        pc = take(DIS, image, pc, "mov rdx, rcx", "sub rdx, rax", "neg rax", "test rdx, rdx",
                  f"lea rbx, [rcx + rax + {model.PERIOD:#x}]", "cmovns rbx, rdx")
    reflect, call = ((0x34924cf, 0x34924de) if cosine else (0x349238b, 0x349239a))
    require(take(DIS, image, pc, f"lea rax, [rbx - {model.HALF-1:#x}]",
                 f"cmp rbx, {model.HALF:#x}", "cmovb rax, rbx", "mov qword ptr [rsp + 8], rax",
                 f"cmp rax, {model.QUARTER:#x}", f"ja {reflect:#x}", "lea rdi, [rsp + 8]",
                 f"jmp {call:#x}") == reflect, "first quadrant")
    require(take(DIS, image, reflect, f"mov ecx, {model.HALF:#x}", "sub rcx, rax",
                 "mov qword ptr [rsp], rcx", "mov rdi, rsp") == call, "second quadrant")
    require(take(DIS, image, call, f"call {QUARTER:#x}", "mov rcx, rax", "neg rcx",
                 f"cmp rbx, {model.HALF:#x}", "cmovb rcx, rax", "mov rax, rcx",
                 "add rsp, 0x10", "pop rbx", "ret") == end, "wave sign or epilogue")


def wave(image):
    """Only the arms reachable for 0 <= x <= 157080. Prove each guard separately."""
    limits = model.bounds()["products"]
    threshold, offset = 0x16a09e667, 0xb504f333
    require(all(0 <= v+offset < threshold for v in
                (model.QUARTER, limits[1]//model.SCALE, limits[2]//model.SCALE))
            and limits[0] <= 0x11436ad99387f, "slow path not excluded")
    pc = take(DIS, image, QUARTER, "push r14", "push rbx", f"movabs r11, {threshold:#x}",
              f"mov ebx, {offset:#x}", "mov r8, qword ptr [rdi]", "lea r14, [r8 + rbx]",
              f"movabs r10, {model.PRODUCT:#x}", "cmp r14, r11", "jae 0x3492137",
              "mov rcx, r8", "imul rcx, r8", "mov rax, rcx", "shr rax, 5",
              f"movabs rdx, {model.SQUARE:#x}", "mul rdx", "mov rsi, rdx", "shr rsi, 7",
              "cmp r14, r11", "jae 0x349217a", "movabs rax, 0x11436ad99387f",
              "cmp rcx, rax", "ja 0x349217a")

    def scaled(pc, dst):
        return take(DIS, image, pc, "imul r10", f"mov {dst}, rdx", "mov rax, rdx",
                    "shr rax, 0x3f", f"sar {dst}, 0xe", f"add {dst}, rax")

    pc = scaled(take(DIS, image, pc, "imul rsi, r8", "mov rax, rsi"), "r9")
    take(DIS, image, pc, "cmp r14, r11", "jb 0x34921d0")
    pc = scaled(take(DIS, image, 0x34921d0, "lea rax, [r9 + rbx]", "cmp rax, r11",
                     "jae 0x34921fb", "mov rax, r9", "imul rax, r8"), "rdi")
    take(DIS, image, pc, "cmp r14, r11", "jb 0x3492254")
    pc = scaled(take(DIS, image, 0x3492254, "add rbx, rdi", "cmp rbx, r11",
                     "jae 0x3492279", "imul rdi, r8", "mov rax, rdi"), "rdi")
    take(DIS, image, pc, "jmp 0x34922ca")
    require(take(DIS, image, 0x34922ca, f"movabs rcx, {model.NEGATIVE:#x}", "mov rax, r9",
                 "imul rcx", "mov rcx, rdx", "shr rcx, 0x3f", "add rcx, rdx", "add rcx, r8",
                 f"movabs rdx, {model.FIFTH:#x}", "mov rax, rdi", "imul rdx", "add rdi, rdx",
                 "mov rax, rdi", "shr rax, 0x3f", "sar rdi, 6", "add rdi, rax", "add rdi, rcx",
                 "mov rax, rdi", "pop rbx", "pop r14", "ret") == HELPERS["quarter_wave"][1],
            "polynomial exit")


def sites(image):
    regions, expected = {}, {}
    for site, start in GATES.items():
        right = site == "b"
        n, guard, *_ = LOOPS["root_"+site]
        sin, cos, addr, neg = (("r14", "r8", "rbp", "rdi") if right else
                               ("rbp", "r10", "rbx", "rcx") if site == "a" else
                               ("rbp", "r8", "rbx", "rdi"))
        setup = ("lea rbp, [r13 + 0xb10]",) if right else ()
        pc = take(DIS, image, start, *setup, f"mov rdi, {addr}", f"call {SINE:#x}", f"mov {sin}, rax",
                  f"mov rdi, {addr}", f"call {COSINE:#x}", f"mov {cos}, rax", f"mov {neg}, {sin}",
                  f"neg {neg}")
        mul = PRODUCTS[site]
        expected[pc] = mul
        pc = take(DIS, image, pc, f"jb {mul:#x}", f"test {cos}, {cos}")
        expected[pc] = mul
        empty = {
            "a": ("xor ebx, ebx", "xor edi, edi", "jmp 0x1c2d0be"),
            "b": ("xor r9d, r9d", "xor ecx, ecx", "mov r10d, 0xb504f333",
                  "movabs r11, 0x16a09e667", "jmp 0x1c2c83e"),
            "c": ("xor edi, edi", "xor r9d, r9d", "mov r10d, 0xb504f333",
                  "lea r11, [rip + 0x1eca9d3]", "jmp 0x1c2d0d4"),
        }
        end = take(DIS, image, pc, f"jne {mul:#x}", *empty[site])
        require(end == (0x1c2b9e9 if right else mul), "unexpected empty exit")
        require(take(DIS, image, mul, f"mov rax, {sin}", f"imul rax, {sin}",
                     f"mov {n}, {cos}", f"imul {n}, {cos}", f"add {n}, rax") == guard, "input sum")
        regions[site] = (start, end if right else guard)
    regions["b_product"] = (PRODUCTS["b"], LOOPS["root_b"][1])
    return regions, expected


def entries(image):
    """Check the normal frame and every direct edge to these four pieces."""
    regions, expected = sites(image)
    protected = {pc for name, (a, b) in regions.items()
                 for pc in range(a+(name != "b_product"), b+(name != "b"))}
    elf = ELFFile(BytesIO(image))
    index = dict(unwind.index(elf))
    base, parser = unwind._info(elf)
    for a, b in ((START, END), *HELPERS.values()):
        fde = parser._parse_entry_at(index[a]-base)
        require(fde["initial_location"] == a and a+fde["address_range"] == b and
                not inplace_closure.landings(image, fde), "different frame or landing", hex(a))
    code = code_at(image, (START, END))
    guards = {k: v[1] for k, v in LOOPS.items()}
    require(all(pc in code for pc in guards.values()) and
            min(protected)-START > 128 and END-max(protected) > 128, "short jump window")
    actual = {}
    for pc, op in code.items():
        if op.group(CS_GRP_JUMP) or op.group(CS_GRP_CALL):
            require(op.operands[0].type == X86_OP_IMM, "computed Motion transfer", hex(pc))
            if op.operands[0].imm in protected:
                actual[pc] = op.operands[0].imm
        if pc+op.size == PRODUCTS["b"]:
            require(op.mnemonic == "jmp" and op.operands[0].imm not in protected, "B fallthrough")
    require(actual == expected, "unexpected branch to argument calculation", actual)
    # All original instructions here use ordinary x86 direct transfer encodings.
    # Count even unaligned rel32 byte patterns, and check symbol/relocation targets.
    near = {}
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not segment["p_flags"] & 1:
            continue
        text, base = segment.data(), segment["p_vaddr"]
        for marker in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", text):
            if marker.end()+4 <= len(text):
                target = base+marker.end()+4+unpack_from("<i", text, marker.end())[0]
                if target in protected:
                    near[base+marker.start()] = target
    require(near == {pc: dst for pc, dst in expected.items() if code[pc].size > 2},
            "unexpected external relative entry", near)
    symbols = [s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(protected.isdisjoint(symbols), "dynamic symbol at internal PC")
    for key in (".rela.dyn", ".rela.plt"):
        for rel in elf.get_section_by_name(key).iter_relocations():
            addend = rel["r_addend"]
            require(protected.isdisjoint((rel["r_offset"], addend, symbols[rel["r_info_sym"]]+addend)),
                    "relocation target inside argument calculation")
    return dict(direct={hex(k): hex(v) for k, v in expected.items()}, near=len(near),
                spans={key: [hex(a), hex(b)] for key, (a, b) in regions.items()})


class TwoReads(reader.Replay):
    """A synthetic interleaving. Both actual memory instructions still execute."""
    def _instruction(self, vm, address, size, data):
        pc = address-blocks.B
        if self.held is not None:
            addr, saved, expected = self.held
            require(pc == expected, "load did not complete")
            vm.mem_write(addr, saved)
            self.held = None
        if pc == GATES[self.site]:
            require(self.index is None, "duplicate call pair", self.site)
            self.index = 0
        if self.index in (0, 1) and pc in INPUT:
            require(pc == INPUT[self.index], "helper order")
            addr = vm.reg_read(blocks.REG["rdi"])
            require(addr == self.ptr, "wrong input slot")
            self.held = addr, bytes(vm.mem_read(addr, 8)), pc+size
            vm.mem_write(addr, blocks.q(self.values[self.index] % model.MOD))
            self.index += 1
        super()._instruction(vm, address, size, data)

    def run(self, item, site, values):
        self.site, self.values = site, values
        self.ptr = movement.OBJECT+0xb10 if site == "b" else movement.ANGLE
        self.index = self.held = None
        result = self.replay_one(item, check=False)
        require(self.held is None and self.index == 2, "unfinished pair")
        loads = [(e[1], e[2], e[3], int.from_bytes(e[4], "little", signed=True))
                 for e in self.events if e[0] == "read" and e[1] in INPUT and e[2] == self.ptr]
        require(loads == [(pc, self.ptr, 8, v) for pc, v in zip(INPUT, values, strict=True)],
                "wrong angle read size or value")
        n = model.pair(*values)
        inputs = [e["n"] for e in result["roots"] if e["site"] == site]
        require(inputs == ([n] if n else []), "different argument or bypass", site, values, inputs)
        return result


def examples(cert):
    items = [(0, -model.QUARTER), (0, 1-model.QUARTER), (0, -78540), (0, 0),
             (78540, 0), (78540, 78540), (model.QUARTER, 0), (1, 1-model.QUARTER), (-1, -1)]
    for case in cert["edges"]:
        items.append((case["angle"],)*2)
    for case in cert["wrap"]["unchanged_square"]:
        x = case["angle"]
        items.extend([(x, x), (x, x % model.PERIOD), (x % model.PERIOD,)*2])
    for field in ("minimum", "maximum"):
        for part in ("ordinary", "wrap"):
            items.append((cert[part][field]["angle"],)*2)
        for row in cert["independent"]["high_words"].values():
            items.append((row[field]["left"], row[field]["right"]))
    # Check each adjacent phase at every folding or wrapping threshold.
    for at in (0, model.QUARTER, model.HALF, model.HALF+model.QUARTER,
               model.PERIOD, model.FIRST_WRAP):
        items.extend((at+k, at+k) for k in range(-2, 3))
    return sorted(set(items))


def replay_pairs(images, cert):
    selected = {"a": (5,), "b": (1, 6, 14, 19), "c": (1, 19)}
    inputs = replay.legacy(images["stock"], 64, 9281)
    variants = {k: TwoReads(blob, detailed=True) for k, blob in images.items()}
    stock = variants["stock"]
    pairs = examples(cert)
    observations, controls, same_square = [], [], []
    counts = {}
    for site, indices in selected.items():
        sites = Counter()
        for index in indices:
            item = inputs[index]
            require(item["route"] == ("a" if site == "a" else "bc"), "legacy route")
            for values in pairs:
                truth = stock.run(item, site, values)
                for key, trial in variants.items():
                    if trial is stock:
                        continue
                    got = trial.run(item, site, values)
                    diff = replay.first_difference(stock.events, trial.events)
                    require(got == truth and diff is None, "changed complete call", key, site, index,
                            values, diff)
                n = model.pair(*values)
                observations.append([site, index, values, truth, len(stock.events)])
                sites["bypass" if not n else str(n >> 32)] += 1
            # Deliberately reuse the first input for the second read. Verify
            # both the root argument and a caller-visible output react.
            x, y = 78540, 0
            mixed = stock.run(item, site, (x, y))
            stable = stock.run(item, site, (x, x))
            changed = [k for k, v in mixed["output"].items() if stable["output"][k] != v]
            require(model.pair(x, x) != model.pair(x, y) and mixed["roots"] != stable["roots"],
                    "negative control")
            controls.append(dict(site=site, index=index, mixed=model.pair(x, y), reused=model.pair(x, x),
                                 changed=changed))
            x = model.FIRST_WRAP
            wrapped = stock.run(item, site, (x, x))
            widened = stock.run(item, site, (x, x % model.PERIOD))
            require(wrapped["roots"] == widened["roots"], "changed square sum", site, index)
            changed = [k for k, v in wrapped["output"].items() if widened["output"][k] != v]
            same_square.append(dict(site=site, index=index, changed=changed))
        require(set(sites) == {"bypass", "0", "1", "2", "3", "4"}, "unobserved category")
        counts[site] = dict(sites)
    require({r["site"] for r in controls if r["changed"]} == set(GATES), "missing observable control")
    require({r["site"] for r in same_square if r["changed"]} == set(GATES), "missing sign witness")
    return {"seed": 9281, "templates": selected, "read_pairs": len(pairs), "calls": len(observations),
            "events_per_image": sum(record[-1] for record in observations),
            "classes": counts, "controls": controls, "same_square": same_square,
            "results": replay.fingerprint(observations)}


def stable_b(images, cert, folder):
    """Use only the regular B10 numeric argument, with no interleaving at either load."""
    initial = replay.legacy(images["stock"], 64, 9281)
    truth = reader.Replay(images["stock"], detailed=True)
    inputs = []
    angles = [x for x, y in examples(cert) if x == y]
    twin = {}
    for index in (1, 6, 14, 19):
        for angle in angles:
            item = deepcopy(initial[index])
            require(reader.COEFF[2] == 0xb10, "B10 position")
            item["input"]["coeff"][2] = angle
            result = truth.replay_one(item, check=False)
            ptr = movement.OBJECT+0xb10
            reads = [(e[1], e[2]-ptr, e[3], int.from_bytes(e[4], "little", signed=True))
                     for e in truth.events if e[0] == "read" and e[2] < ptr+8 and ptr < e[2]+e[3]]
            require(reads == [(pc, 0, 8, angle) for pc in INPUT] and result["route"] == "bc" and
                    result["roots"][0]["n"] == model.pair(angle, angle), "stable input", index, angle)
            if index == 14 and angle in (model.FIRST_WRAP, model.FIRST_WRAP % model.PERIOD):
                twin[angle] = result
            item["output"] = result["output"]
            inputs.append(item)
    proof, _ = replay.validate(images, inputs)
    wrap = twin[model.FIRST_WRAP]
    reduced = twin[model.FIRST_WRAP % model.PERIOD]
    changed = [k for k, v in wrap["output"].items() if reduced["output"][k] != v]
    require(wrap["roots"] == reduced["roots"] and changed == ["point", "factor"],
            "missing unmodified input witness")
    # The unmodified numeric arguments also admit a native full-call replay.
    # Keep the interleavings confined to the instruction emulator.
    corpus = common.native.corpus({"b10": inputs}, len(inputs))
    fixtures = {}
    proofs = {"v25ra": common.PROOFS["ra"], "exact3": exact.PROOF}
    for label, path in SOURCES.items():
        additions = {}
        if label in proofs:
            rows = json.loads(proofs[label].read_bytes())["layout"]["roots"]
            additions = {v["start"]: v["size"] for v in rows.values()}
        record = common.native.compile_fixture(folder/label, path, additions)
        require(record["image_sha256"] == IMAGES[label], "different native parent", label)
        check = common.native.run_one(folder/label/"motion", corpus)["b10"]
        require(check["calls"] == len(inputs) and check["ns"] == 0, "unexpected clock or count")
        fixtures[label] = record["binary_sha256"]
    return proof | {"angles": len(angles), "wrap_angles": sum(x >= model.FIRST_WRAP for x in angles),
                    "native": fixtures, "output_bytes": sha(corpus.outputs),
                    "same_roots": {str(k): v for k, v in twin.items()}}


def negative(raw, cert):
    # Altering the quarter-period offset by one makes both components zero
    # when the original inputs are 0 and 1-Q. The real parent skips the root.
    mutant = bytearray(raw)
    pc = COSINE + 8
    ins = code_at(raw, (pc, pc+7))[pc]
    require(ins.mnemonic == "lea" and ins.disp == model.QUARTER and ins.disp_size == 4,
            "offset instruction")
    at = pc + ins.disp_offset
    mutant[at:at+4] = (model.QUARTER-1).to_bytes(4, "little")
    try:
        fold(mutant, True)
    except ValueError as exc:
        require(exc.args[0] == "root instruction", "unrelated negative rejection")
    else:
        raise ValueError("missed offset mutation")
    altered = TwoReads(bytes(mutant), detailed=True)
    base = replay.legacy(raw, 6, 9281)[5]
    try:
        altered.run(base, "a", (0, 1-model.QUARTER))
    except ValueError as exc:
        require(exc.args[0] == "different argument or bypass" and altered.roots == [],
                "unexpected changed result")
    else:
        raise ValueError("offset mutation failed to remove the root")
    angle = model.FIRST_WRAP+1
    unbounded = model.first(angle)**2 + model.first((angle+model.QUARTER) % model.PERIOD)**2
    n = model.pair(angle, angle)
    require(unbounded != n and cert["wrap"]["different_without_wrap"] == 157078 and
            cert["wrap"]["changed_component"] == 157079, "no overflow witness")
    return dict(first_different_sum=dict(angle=angle, widened=unbounded, native=n),
                offset=dict(pc=hex(pc), input=[0, 1-model.QUARTER], expected_n=1, changed="bypass"))


def verify(folder):
    folder.mkdir(mode=0o700, exist_ok=False, parents=True)
    images = {k: path.read_bytes() for k, path in SOURCES.items()}
    require({k: sha(v) for k, v in images.items()} == IMAGES, "different local product")
    cert = model.certificate()
    require(cert == json.loads(MATH.read_bytes()), "different trigonometric classes")
    raw = images["stock"]
    edges = None
    for key, image in images.items():
        for a, b in HELPERS.values():
            require(image[a:b] == raw[a:b], "helper changed", key, a)
        fold(image, False)
        fold(image, True)
        wave(image)
        targets = entries(image)
        for a, b in targets["spans"].values():
            lo, hi = int(a, 16), int(b, 16)
            require(raw[lo:hi] == image[lo:hi], "changed argument assembly", key)
        if edges is None:
            edges = targets
        require(edges == targets, "different caller edges", key)
    with TemporaryDirectory(dir=folder) as tmp:
        machine = native(Path(tmp), raw)
        fixed = stable_b(images, cert, Path(tmp))
    return dict(images=IMAGES, math=sha_file(MATH), predecessors=edges, native=machine,
                stable=fixed, interleaved=replay_pairs(images, cert),
                negative=negative(raw, cert))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    result = verify(args.directory.resolve())
    encoded = (json.dumps(result, sort_keys=True, indent=1) + "\n").encode()
    if args.receipt:
        require(args.receipt.read_bytes() == encoded, "different Motion angle proof")
    else:
        with (args.directory/"proof.json").open("xb") as output:
            output.write(encoded)
    print(result["native"], result["stable"]["calls"], result["interleaved"]["calls"], result["negative"])
