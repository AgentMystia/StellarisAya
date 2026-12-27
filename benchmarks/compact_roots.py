"""Same-RVA CPU measurements of the three integer coordinate loops.

Build and verify before timing. No timing probes run in the game. Native
fixtures read a single round identifier and emit one row per task.
"""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from math import isqrt
import os
from pathlib import Path
from random import Random
from statistics import median
import struct
import subprocess

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, PREVIOUS, RELEASE, V21B, V22P, build, inplace
from verification import blocks, compact_roots, mutation_refinement_roots as roots
from verification.root_flow import LOOPS, require, take


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LAB = REPO/"build/static-recompile"
HASH = dict(stock=ORIGINAL, v22p=V22P, v21b=V21B, v9=RELEASE)
SOURCE = {name: LAB/"candidates"/name/"stellaris" for name in HASH}
SOURCE["stock"] = REPO.parent/"bootstrap/stellaris"
PLAN = HERE/"compact_roots_plan.zh-CN.md"
DIS = compact_roots.DIS
SITES = tuple(LOOPS)
SHORT = dict(root_a=0x1c2c740, root_b=0x1c2bbb4, root_c=0x1c2ccb0)
SAMPLE_PC = 0x1c2c718
SAMPLE_HASH = "e70022b38be3fc3e738bae2303f82353a4e775152f1de031538845d3b5365fa7"
TRACE_HASH = "a215b233b1ea0e0f30413b5b2cefaca7ed261cc3fc6475e4d9504fe0b13725c1"
MASK, SIGN = roots.MASK, roots.SIGN
RECORD = struct.Struct("<5Q")
SEED = 27144646


def digest(data):
    return sha256(data).hexdigest()


def packed(nums):
    return b"".join(struct.pack("<Q", n) for n in nums)


def orders():
    labels = list(HASH)
    order = []
    for k in range(len(labels)):
        row = labels[k:] + labels[:k]
        order += [row, row[::-1]]
    return order


def history(raw):
    root = LAB/"live/yearV8Inputs"
    identity = json.loads((root/"identity.json").read_bytes())
    old = (LAB/"candidates/v8/stellaris").read_bytes()
    require(identity["image"] == PREVIOUS == digest(old) and identity["date"] == "2310.03.25",
            "historical build")
    _, a, _, _, _, b = LOOPS["root_a"]
    require(old[a:b] == raw[a:b], "modified historical path")
    roots.rx(ELFFile(BytesIO(old)), a, b)
    take(DIS, raw, SAMPLE_PC, "add rax, rsi")
    seq = list(DIS.disasm(old[a:b], a))
    require(seq[-1].address+seq[-1].size == b and SAMPLE_PC in {i.address for i in seq},
            "sampling instruction")
    require(not any(i.reg_name(r) in {"rdi", "edi", "di", "dil"}
                    for i in seq for r in i.regs_access()[1]), "RDI was overwritten")
    sampler = (REPO/"static-recompile/profiler/sample.cpp").read_text()
    require('if (ip == 0x1c2c718) inputs << "norm " << s.di' in " ".join(sampler.split()),
            "norm register selection")
    text = (root/"sim.tsv").read_bytes()
    inputs = (root/"sim.tsv.inputs").read_bytes()
    require((digest(text), digest(inputs)) == (TRACE_HASH, SAMPLE_HASH), "historical files changed")
    line = text.split(b"\n", 1)[0].split()
    head = dict(zip(line[1::2], line[2::2], strict=True))
    points = Counter()
    count = 0
    for line in text.splitlines():
        if line.startswith(b"#"):
            continue
        count += 1
        if line.endswith(b"\tmain\t1c2c718"):
            points[line.split()[1]] += 1
    values = [int(line.split()[1]) for line in inputs.splitlines() if line.startswith(b"norm ")]
    require(count == int(head[b"samples"]) and sum(points.values()) == len(values) == 1104,
            "sample count")
    return values, dict(image=PREVIOUS, date=identity["date"], pc=hex(SAMPLE_PC),
        aggregate_threads=len(points), main=points[head[b"pid"]], total=count,
        period_ns=int(head[b"period_ns"]), lost=int(head[b"lost"]),
        observations=len(values), distinct=len(set(values)), minimum=min(values),
        maximum=max(values), median=median(values), trace=TRACE_HASH, inputs=SAMPLE_HASH,
        norm=digest(packed(values)))


def calculate(n, label):
    """Independent mathematical output and number of actual divisions."""
    if n < 2:
        return n, 0
    if n >= SIGN:
        signed = n - (1 << 64)
        y = n >> 1
        for count in range(1, 65):
            if y == 0 or (y == -1 and n == SIGN):
                return None, count
            quotient = -(abs(signed)//y) if y > 0 else abs(signed)//(-y)
            total = y + quotient
            updated = total // 2 if total >= 0 else -(abs(total)//2)
            if updated >= y:
                return y & MASK, count
            y = updated
        raise ValueError("nonterminating high-bit input")
    p = 1 << ((n.bit_length()+1)//2)
    if label == "stock":
        y = n//2
    elif label == "v22p":
        y = n//2 if n < 8 else p
    else:
        y = (p+n//p)//2
    root = isqrt(n)
    for count in range(1, 64):
        updated = (y+n//y)//2
        if updated >= y:
            require(y == root, "wrong root", label, n)
            return root, count
        y = updated
    raise ValueError("nonterminating positive input")


def datasets(norm):
    rng = Random(SEED)
    def shuffled(values):
        values = list(values)
        rng.shuffle(values)
        return values

    def widths(first, last):
        return shuffled(rng.randrange(1 << (w-1), 1 << w)
                        for w in range(first, last+1) for _ in range(16))

    rows = {f"fixed_{n}": ([n]*256, 4096) for n in range(8)}
    square = isqrt(SIGN-1)**2
    edge = shuffled(range(MASK-127, MASK+1))
    rows.update(
        small_mixed=(shuffled(list(range(8))*32), 4096),
        threshold=(shuffled(list(range(8, 32))*10), 1024),
        short=(widths(6, 12), 2048), medium=(widths(13, 24), 1024),
        word32=(widths(25, 32), 1024),
        below32=(shuffled(range((1<<32)-128, 1<<32)), 1024),
        above32=(shuffled(range(1<<32, (1<<32)+128)), 1024),
        long=(widths(33, 63), 192),
        last_square=(shuffled(range(square-64, square+64)), 512),
        signed_max=(shuffled(range(SIGN-128, SIGN)), 512),
        signed_min=(shuffled(range(SIGN, SIGN+128)), 256),
        unsigned_max=(edge, 256), norm=(norm, 128))
    return rows


class Probe(roots.Run):
    def __init__(self, image, name, label):
        super().__init__(image, name, iteration_pc=LOOPS[name][3]+5)
        take(DIS, image, LOOPS[name][3]+5, "idiv rsi")
        if label != "v22p":
            take(DIS, image, SHORT[name], "div esi")
            ptr = blocks.B + SHORT[name]
            self.vm.hook_add(uc.UC_HOOK_CODE, self.div, begin=ptr, end=ptr)

    def div(self, *_):
        self.short += 1

    def check(self, n, label, site, state):
        self.short = 0
        result = super().run(state)
        expected, count = calculate(n, label)
        require((expected is None) == bool(self.faults), "exception mismatch", site, n)
        require(expected is None or result["rsi"] == expected, "answer mismatch", site, n)
        require(self.short+self.iterations == count, "division count", site, n, label)
        expected_short = count if label != "v22p" and n < 1 << 32 else 0
        require(self.short == expected_short, "division width", site, n, label)
        return tuple(result.items()), (self.short, self.iterations)


def audit(image, label, values, control):
    """Count real DIV/IDIV PCs outside timing, including the first #DE."""
    counts = {}
    adverse = 0
    for site in SITES:
        reg = LOOPS[site][0]
        guest = Probe(image, site, label)
        rng = Random(SEED)
        for n in values:
            state = blocks.registers(rng)
            state[reg] = n
            state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
            result, divisions = guest.check(n, label, site, state)
            if label == "stock":
                control[site, n] = result
            require(control[site, n] == result, "exit register mismatch", site, label, n)
            require(counts.setdefault(n, divisions) == divisions, "site-dependent divisions")
            adverse += int(bool(guest.faults))
    return counts, adverse


def table(rows, counts):
    values, answers, header = [], [], []
    summary = {}
    for name, (all_values, reps) in rows.items():
        used = [n for n in all_values if calculate(n, "stock")[0] is not None]
        require(used, "empty distribution")
        correct = [calculate(n, "stock")[0] for n in used]
        header.append((len(values), len(used), reps))
        values.extend(used)
        answers.extend(correct)
        divisions = {}
        for label, numbers in counts.items():
            short, wide = zip(*(numbers[n] for n in used))
            divisions[label] = [sum(short), sum(wide)]
        summary[name] = dict(size=len(used), repeats=reps, excluded=len(all_values)-len(used),
                             values=digest(packed(used)), answers=digest(packed(correct)),
                             checksum=sum(correct) & MASK, divisions=divisions)
    def array(numbers):
        return ",".join(f"{i}ULL" for i in numbers)
    fields = ",".join("{%d,%d,%d}" % item for item in header)
    return (f"static const Word values[] = {{{array(values)}}};\n"
            f"static const Word answers[] = {{{array(answers)}}};\n"
            f"static const Case cases[] = {{{fields}}};\n"), summary


def assemble(directory, label, data, cases):
    """Copy only reachable blocks (including B's noncontiguous tiny path)."""
    path = SOURCE[label]
    elf = ELFFile(BytesIO(data))
    directory.mkdir(mode=0o700)
    regions = {}
    fast = []

    def emit(a, b):
        roots.rx(elf, a, b)
        regions[a] = data[a:b]
        return f'    .incbin "{path}", {a}, {b-a}'

    assembly = ["""
    .text
    .global _start,root_a,root_b,root_c
    _start:
       call run
       mov %eax, %edi
       mov $60, %eax
       syscall
       ud2
    """]
    for name in SITES:
        assembly.extend(["    .p2align 5", name+":", "    push %rbx", "    mov %rdi, %rcx",
                         "    jmp gate_"+name])
    assembly.append('.section .coords,"ax",@progbits')
    for name in sorted(SITES, key=lambda x: LOOPS[x][1]):
        reg, a, small, _, _, end = LOOPS[name]
        assembly.extend([f"    .org {a-0x1c2b000}, 0xcc", "gate_"+name+":"])
        if name == "root_b":
            assembly.extend([emit(a, inplace.ROOTS[name][2]), f"    .org {small-0x1c2b000}, 0xcc",
                             emit(small, end)])
        else:
            assembly.append(emit(a, end))
        assembly.extend(["    mov %rsi,%rax", "    pop %rbx", "    ret"])
        if label in ("v21b", "v9"):
            _, start, resume, *_ = build.SITES[name]
            dst = roots.redirect(data, start, resume)
            block = roots.seed_block(dst, resume, reg)
            require(data[dst:dst+len(block)] == block, "external seed mismatch", name)
            fast.append((dst, emit(dst, dst+len(block))))
    if fast:
        assembly.append('.section .seed,"ax",@progbits')
        for dst, code in sorted(fast):
            assembly.extend([f"    .org {dst-0x5910000}, 0xcc", code])
    assembly.append('.section .note.GNU-stack,"",@progbits')
    script = """
    ENTRY(_start)
    PHDRS {
        coord PT_LOAD FLAGS(5);
        %s
        main PT_LOAD FLAGS(5);
        stack PT_GNU_STACK FLAGS(6);
    }
    SECTIONS {
        .coords 0x1c2b000 : { *(.coords) } :coord
        %s
        .runner 0x6000000 : { *(.text*) *(.rodata*) } :main
        /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
    }
    """ % (("seed PT_LOAD FLAGS(5);" if fast else ""),
           (".seed 0x5910000 : { *(.seed) } :seed" if fast else ""))
    (directory/"cases.inc").write_text(cases)
    (directory/"sites.S").write_text("\n".join(assembly)+"\n")
    (directory/"link.ld").write_text(script)
    def run(*args):
        subprocess.run(args, cwd=directory, check=True)
    run("gcc", "-c", "sites.S", "-o", "sites.o")
    run("gcc", "-c", "-O2", "-ffreestanding", "-fno-pic", "-fno-builtin", "-fno-stack-protector",
        "-fno-tree-loop-distribute-patterns", "-Wall", "-Wextra", "-Werror", "-I.",
        HERE/"compact_roots.c", "-o", "runner.o")
    run("ld", "--build-id=none", "-T", "link.ld", "sites.o", "runner.o", "-o", "fixture")
    binary = (directory/"fixture").read_bytes()
    final = ELFFile(BytesIO(binary))
    require(final["e_entry"] == 0x6000000, "fixture entry")
    for segment in final.iter_segments():
        require(segment["p_type"] in ("PT_LOAD", "PT_GNU_STACK") and
                segment["p_flags"] == (5 if segment["p_type"] == "PT_LOAD" else 6),
                "fixture mapping")
    for addr, expected in regions.items():
        offset, = final.address_offsets(addr, len(expected))
        require(binary[offset:offset+len(expected)] == expected, "wrong linked block", hex(addr))
    for site in SITES:
        end = LOOPS[site][-1]
        offset, = final.address_offsets(end, 5)
        require(binary[offset:offset+5] == bytes.fromhex("48 89 f0 5b c3"), "exit stub", site)
    return dict(image=digest(data), executable=digest(binary),
                runner=digest(final.get_section_by_name(".runner").data()),
                regions={hex(k): [len(v), digest(v)] for k, v in sorted(regions.items())})


def launch(root, setup, name, index):
    fixture = root/name/"fixture"
    require(digest(fixture.read_bytes()) == setup["images"][name]["executable"],
            "fixture changed", name)
    raw = subprocess.check_output([str(fixture)], input=bytes([index]), timeout=30)
    samples = setup["cases"]
    tasks = len(samples)*len(SITES)
    times = {}
    for step, (site, case, work, checksum, ns) in enumerate(RECORD.iter_unpack(raw)):
        expected = step if index == 255 else (
            (index//2*7 + (tasks-1-step if index%2 else step)) % tasks)
        require(0 <= site < len(SITES) and case < len(samples) and
                expected == case*len(SITES)+site, "wrong task order")
        label = list(samples)[case]
        cell = samples[label]
        reps = 1 if index == 255 else cell["repeats"]
        require(work == cell["size"]*reps and checksum == cell["checksum"]*reps & MASK,
                "wrong work or result", name, site, label)
        key = SITES[site]+"/"+label
        require(key not in times and (ns == 0) == (index == 255), "timing record")
        times[key] = ns
    require(len(times) == tasks, "missing records")
    return times


def prepare(root):
    root.mkdir(mode=0o700, parents=True)
    raw = SOURCE["stock"].read_bytes()
    require(digest(raw) == ORIGINAL, "stock build")
    norm, sample = history(raw)
    rows = datasets(norm)
    unique = sorted({x for seq, _ in rows.values() for x in seq})
    control, counts, fault_counts = {}, {}, {}
    for label, path in SOURCE.items():
        data = path.read_bytes()
        require(digest(data) == HASH[label], "unexpected build", label)
        if label == "v22p":
            compact_roots.shape(raw, data)
        elif label != "stock":
            roots.shape(raw, data)
        counts[label], fault_counts[label] = audit(data, label, unique, control)
    require(len(set(fault_counts.values())) == 1, "inconsistent divide faults")
    cases, summary = table(rows, counts)
    images = {label: assemble(root/label, label, path.read_bytes(), cases)
              for label, path in SOURCE.items()}
    require(len({r["runner"] for r in images.values()}) == 1 and
            all(v["image"] == HASH[k] for k, v in images.items()), "unequal fixture runners")
    setup = dict(plan=digest(PLAN.read_bytes()), images=images, order=orders(), cases=summary,
                 samples=sample, distinct=len(unique), audited_per_image=len(unique)*len(SITES),
                 faults_per_image=fault_counts["stock"], seed=SEED)
    for name in images:
        launch(root, setup, name, 255)
    (root/"inputs.json").write_text(json.dumps(setup, indent=1)+"\n")
    print("Non-timed verification complete.", len(unique), "distinct inputs.",
          setup["faults_per_image"], "divide exceptions per image.")


def series_info(setup):
    require(setup["order"] == orders() and setup["plan"] == digest(PLAN.read_bytes()),
            "comparison plan changed")
    require({k: v["image"] for k, v in setup["images"].items()} == HASH,
            "unknown timed image")
    require(len({v["runner"] for v in setup["images"].values()}) == 1, "unequal runners")
    rows = datasets([])
    require(list(rows) == list(setup["cases"]) and setup["samples"]["inputs"] == SAMPLE_HASH
            and setup["samples"]["trace"] == TRACE_HASH and setup["seed"] == SEED,
            "input set")
    for name, case in setup["cases"].items():
        values, repeats = rows[name]
        require(case["size"] > 0 and case["repeats"] == repeats and
                set(case["divisions"]) == set(HASH), "case", name)
        if name == "norm":
            require(case["values"] == setup["samples"]["norm"] and
                    case["size"] == setup["samples"]["observations"] == 1104 and not case["excluded"],
                    "norm provenance")
            continue
        used = [n for n in values if calculate(n, "stock")[0] is not None]
        expected = [calculate(n, "stock")[0] for n in used]
        require(len(used) == case["size"] and len(values)-len(used) == case["excluded"] and
                digest(packed(used)) == case["values"] and digest(packed(expected)) == case["answers"]
                and case["checksum"] == sum(expected) & MASK, "synthetic inputs", name)
        for label, actual in case["divisions"].items():
            counts = [0, 0]
            for n in used:
                wide = label == "v22p" or n >= 1 << 32
                counts[int(wide)] += calculate(n, label)[1]
            require(counts == actual, "synthetic division counts", name, label)
    return {site+"/"+name: c["size"]*c["repeats"] for site in SITES
            for name, c in setup["cases"].items()}


def measure(root, cpu):
    setup = json.loads((root/"inputs.json").read_text())
    tasks = series_info(setup)
    os.sched_setaffinity(0, {cpu})
    require(os.sched_getaffinity(0) == {cpu}, "pin failed")
    model = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                 if line.startswith("model name"))
    timings = {k: {v: [] for v in HASH} for k in tasks}
    with (root/"runs.jsonl").open("x") as stream:
        for round_no, labels in enumerate(orders()):
            for name in labels:
                result = launch(root, setup, name, round_no)
                require(result.keys() == tasks.keys(), "unexpected series")
                stream.write(json.dumps(dict(round=round_no, image=name, ns=result))+"\n")
                stream.flush()
                for key, value in result.items():
                    timings[key][name].append(value)
    series = dict(setup, cpu=cpu, processor=model, ns=timings)
    summarize(series)
    with (root/"results.json").open("x") as output:
        data = json.dumps(series, ensure_ascii=False, separators=(",", ":"))
        for prefix in (*SITES, "images", "order", "samples", "cases", "ns"):
            data = data.replace(',"'+prefix, ',\n"'+prefix)
        output.write(data+"\n")
    print("Recorded", len(timings), "site/distribution combinations on CPU", cpu)


def compare(ns, work, reference):
    before, after = ns[reference], ns["v22p"]
    def sample(values):
        mid = median(values)
        return dict(ns_per_call=mid/work, slowest_ns=max(values)/work,
                    spread=100*(max(values)-min(values))/mid)
    a, b = sample(before), sample(after)
    changes = [100*(y/x-1) for x, y in zip(before, after, strict=True)]
    mid = median(changes)
    direction = "mixed"
    if abs(mid) > max(a["spread"], b["spread"]):
        if max(changes) < 0:
            direction = "faster"
        elif min(changes) > 0:
            direction = "slower"
    return dict(reference=a, trial=b, changes=changes, median=mid, direction=direction)


def summarize(data):
    work = series_info(data)
    require(data["ns"].keys() == work.keys(), "incomplete run set")
    result = {}
    for k, calls in work.items():
        ns = data["ns"][k]
        require(set(ns) == set(HASH) and all(len(t) == 8 and all(type(x) is int and x > 0 for x in t)
                                             for t in ns.values()),
                "incomplete process pairs", k)
        result[k] = {ref: compare(ns, calls, ref) for ref in HASH if ref != "v22p"}
    return result


def replay(root):
    """Reconstruct the complete comparison from the append-only local records."""
    setup = json.loads((root/"inputs.json").read_bytes())
    series = json.loads((root/"results.json").read_bytes())
    require(all(series[k] == value for k, value in setup.items()), "changed setup")
    keys = [site+"/"+name for name in setup["cases"] for site in SITES]
    lines = (root/"runs.jsonl").read_text().splitlines()
    require(len(lines) == len(orders())*len(HASH), "missing or extra process")
    for j, line in enumerate(lines):
        i, pos = divmod(j, len(HASH))
        label = orders()[i][pos]
        item = json.loads(line)
        require(item["round"] == i and item["image"] == label, "process order", j)
        order = [keys[((i//2)*7 + (len(keys)-1-k if i%2 else k)) % len(keys)]
                 for k in range(len(keys))]
        require(list(item["ns"]) == order, "case order", j)
        require(all(series["ns"][key][label][i] == value for key, value in item["ns"].items()),
                "different raw observation", j)
    norm, observations = history(SOURCE["stock"].read_bytes())
    values = [calculate(n, "stock")[0] for n in norm]
    info = series["cases"]["norm"]
    require(observations == series["samples"] and digest(packed(values)) == info["answers"]
            and sum(values) == info["checksum"], "historical result mismatch")
    for label, pair in info["divisions"].items():
        require(pair == [0, sum(calculate(n, label)[1] for n in norm)], "historical count", label)
    summarize(series)
    print("All input, result and timing records matched.")


def report(path):
    data = json.loads(path.read_bytes())
    summary = summarize(data)
    print("site/distribution   O(ns)   P(ns)   worst P   change% vs O / B / V   P vs O")
    for task, vs in summary.items():
        row = vs["stock"]
        values = " ".join(f'{s["median"]:+8.2f}' for s in vs.values())
        print(f'{task:22s} {row["reference"]["ns_per_call"]:7.3f} '
              f'{row["trial"]["ns_per_call"]:7.3f} {row["trial"]["slowest_ns"]:7.3f} '
              f'{values} {row["direction"]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("build", "time", "report", "replay"))
    parser.add_argument("path", nargs="?", type=Path,
                        help="private output folder for build/time or JSON path for report")
    parser.add_argument("--cpu", type=int, default=max(os.sched_getaffinity(0)))
    args = parser.parse_args()
    if args.stage == "report":
        report(args.path or HERE/"compact_roots_report.json")
    elif args.path is None:
        parser.error("a private output folder is required")
    elif args.stage == "replay":
        replay(args.path.resolve())
    elif args.stage == "build":
        prepare(args.path.resolve())
    else:
        measure(args.path.resolve(), args.cpu)


if __name__ == "__main__":
    main()
