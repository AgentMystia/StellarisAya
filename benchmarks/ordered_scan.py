"""Time two real economy parents and one capacity fragment in isolated ELFs.

Each static executable has its own original/candidate instruction bytes at
the same RVAs. No loader, game process, player state, or mapped game asset.
"""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
from statistics import median
import struct
import subprocess

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL, RELEASE, V21B

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PRIVATE = REPO / "build/static-recompile/candidates"
PARENTS = ("category", "resource", "cap_de_fragment")
CASES = ("miss", "first", "last", "mixed")
RECORD = struct.Struct("<7Q")


def image(path, directory, lengths, work):
    data = path.read_bytes()
    digest = sha256(data).hexdigest()
    if digest not in (ORIGINAL, RELEASE, V21B):
        proof = path.parent / "scans.json"
        if not proof.exists():
            proof = path.parent / "hybrid.json"
        report = json.loads(proof.read_text())
        if not (report["candidate"] == digest and report["original"] == ORIGINAL and
                "boundaries" in report and
                len(report["arbitrary_cursor"]) == len(report["sites"]) == 36):
            raise ValueError("unverified parent variant")
    return link_checked(path, directory, lengths, work, data, digest)


def link_checked(path, directory, lengths, work, data, digest):
    """Build only after the caller's independent proof has accepted this image."""
    if sha256(data).hexdigest()!=digest:
        raise ValueError("image changed after verification")
    elf = ELFFile(io.BytesIO(data))
    directory.mkdir(mode=0o700)
    sections = {}
    def add(name, at, code, writable=False):
        sections[name] = (at, code, writable)
    def take(a, b):
        return f'.incbin "{path.resolve()}", {a}, {b - a}'
    add("category", 0xde0a20, take(0xde0a20, 0xde0ddb))
    add("resource", 0xde1a70, take(0xde1a70, 0xde1e27))
    # Exit at +0x74, before the caller adds r15 and may recurse.
    add("cap", 0x14e7c47, f"""
        {take(0x14e7c47, 0x14e7c74)}
        mov %rbp, %rax
        pop %rbp
        ret
        .org {0x14e7ce0 - 0x14e7c47}
        {take(0x14e7ce0, 0x14e7d28)}
    """)
    add("getter", 0x27451f0, take(0x27451f0, 0x2745202))
    add("zero", 0x3af75e0, take(0x3af75e0, 0x3af75e8))
    add("definitions", 0x47c7538, ".zero 8", True)
    add("profile", 0x551b2c0, ".zero 1", True)
    for suffix in ("sre", "aya"):
        section = elf.get_section_by_name(".text." + suffix)
        if section:
            a = section["sh_offset"]
            add(suffix, section["sh_addr"], take(a, a + section.data_size))
    assembly = ["""
        .text
        .global _start,capacity
        _start:
          call run
          mov %eax, %edi
          mov $60, %eax
          syscall
          ud2
        capacity:
          push %rbp
          jmp cap
    """]
    phdrs, output = [], []
    for name, (at, code, rw) in sorted(sections.items(), key=lambda x: x[1][0]):
        flags = "aw" if rw else "ax"
        assembly += [f'.section .ord_{name},"{flags}",@progbits', f".global {name}", name + ":", code]
        phdrs.append(f"seg_{name} PT_LOAD FLAGS({6 if rw else 5});")
        output.append(f".ord_{name} {at:#x} : {{ *(.ord_{name}) }} :seg_{name}")
    assembly += ['.section .note.GNU-stack,"",@progbits']
    script = f"""
    ENTRY(_start)
    PHDRS {{ {' '.join(phdrs)} runner PT_LOAD FLAGS(5); vars PT_LOAD FLAGS(6); }}
    SECTIONS {{
      {' '.join(output)}
      .runner 0x6000000 : {{ *(.text*) *(.rodata*) }} :runner
      .vars 0x6100000 : {{ *(.data*) }} :vars
      .bss 0x6200000 : {{ *(.bss*) *(COMMON) }} :vars
      /DISCARD/ : {{ *(.comment) *(.eh_frame*) *(.note*) }}
    }}
    """
    (directory / "segments.S").write_text("\n".join(assembly) + "\n")
    (directory / "layout.ld").write_text(script)
    (directory / "cases.inc").write_text(f"#define WORK {work}\n#define MAX_COUNT {max(4,max(lengths))}\n"
        f"static const uint32_t lengths[] = {{{','.join(map(str, lengths))}}};\n")
    def run(*cmd):
        subprocess.run(cmd, check=True, cwd=directory)
    run("gcc", "-c", "segments.S", "-o", "segments.o")
    run("gcc", "-c", "-ffreestanding", "-fno-pic", "-fno-builtin", "-fno-stack-protector",
        "-fno-tree-loop-distribute-patterns", "-O2", "-Wall", "-Wextra", "-Werror", "-I.",
        HERE / "ordered_scan.c", "-o", "runner.o")
    run("ld", "--build-id=none", "-T", "layout.ld", "segments.o", "runner.o", "-o", "parent")
    executable = directory / "parent"
    binary = executable.read_bytes()
    trial = ELFFile(io.BytesIO(binary))
    for name, (at, _, rw) in sections.items():
        part = trial.get_section_by_name(".ord_" + name)
        if part["sh_addr"] != at:
            raise ValueError("wrong section address", name)
        if name == "cap":
            payload = part.data()
            if (payload[:0x14e7c74-at] != data[at:0x14e7c74] or
                    payload[0x14e7ce0-at:] != data[0x14e7ce0:0x14e7d28]):
                raise ValueError("changed capacity fragment")
        elif not rw:
            source = elf.get_section_by_name(".text." + name) if name in ("aya", "sre") else None
            expected = source.data() if source else data[at:at + part.data_size]
            if part.data() != expected:
                raise ValueError("changed code", name)
    return dict(image=digest, executable=sha256(binary).hexdigest())


def sample(path, lengths):
    raw = subprocess.check_output([str(path)])
    result = {}
    for p, d, n, iterations, value, count, ns in RECORD.iter_unpack(raw):
        key = f"{PARENTS[p]}/{CASES[d]}/{n}"
        if n not in lengths or iterations == 0 or key in result or ns == 0:
            raise ValueError("bad record", key)
        result[key] = [iterations, value, count, ns]
    if len(result) != len(PARENTS) * len(CASES) * len(lengths):
        raise ValueError("incomplete run")
    return result


def measure(root, images, lengths, cpu):
    os.sched_setaffinity(0, {cpu})
    reference = None
    records = []
    labels = list(images)
    # Four rotated runs and their mirrors give eight independent processes
    # per image. One comparison uses a baseline process only once.
    for start in range(4):
        order = labels[start:] + labels[:start]
        for names in (order, order[::-1]):
            batch = {}
            for name in names:
                exe = root / name / "parent"
                if sha256(exe.read_bytes()).hexdigest() != images[name]["executable"]:
                    raise ValueError("changed trial", name)
                values = sample(exe, lengths)
                check = {k: row[:3] for k, row in values.items()}
                if reference is None:
                    reference = check
                if reference != check:
                    raise ValueError("different parent results", name)
                batch[name] = values
            records.append(batch)
    summary = {}
    for key in reference:
        base = [row["v21b"][key][-1] for row in records]
        summary[key] = {
            "baseline_ns": median(base) / reference[key][0],
            "spread_percent": (max(base) - min(base)) * 100 / median(base),
            "change_percent": {
                name: [round(100 * (row[name][key][-1] / elapsed - 1), 3)
                       for row, elapsed in zip(records, base, strict=True)] for name in labels}}
    return dict(cpu=cpu, images=images, lengths=lengths, records=records, summary=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("build", "time"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--variant", type=Path, nargs="*", default=[])
    parser.add_argument("--lengths", type=int, nargs="+", default=[1, 7, 17, 31, 64, 113, 255, 512])
    parser.add_argument("--cpu", type=int, default=max(os.sched_getaffinity(0)))
    parser.add_argument("--work", type=int, default=384)
    args = parser.parse_args()
    root = args.output.resolve()
    if args.stage == "build":
        lengths = args.lengths
        if min(lengths) < 0 or max(lengths) > 32768 or len(set(lengths)) != len(lengths):
            raise ValueError("invalid length set")
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        paths = dict(stock=REPO.parent / "bootstrap/stellaris", v9=PRIVATE / "v9/stellaris",
                     v21b=PRIVATE / "v21b/stellaris")
        for path in args.variant:
            if path.name in paths or path.name in ("", ".", ".."):
                raise ValueError("invalid variant", path)
            paths[path.name] = path / "stellaris"
        if not 32 <= args.work <= 8192:
            raise ValueError("invalid work multiplier")
        images = {name: image(path, root / name, lengths, args.work) for name, path in paths.items()}
        for name, known in zip(("stock", "v9", "v21b"), (ORIGINAL, RELEASE, V21B), strict=True):
            if images[name]["image"] != known:
                raise ValueError("baseline mismatch", name)
        (root / "inputs.json").write_text(json.dumps(
            dict(images=images, lengths=lengths, work=args.work), indent=2))
        print("built", len(images), "standalone fixtures")
    else:
        inputs = json.loads((root / "inputs.json").read_text())
        with (root / "results.json").open("x") as out:
            results = measure(root, inputs["images"], inputs["lengths"], args.cpu)
            json.dump(results, out, indent=2)
        for key, row in results["summary"].items():
            print(key, f'{row["baseline_ns"]:.2f}', " ".join(f"{name} {median(changes):+.2f}%"
                  for name, changes in row["change_percent"].items() if name != "v21b"))


if __name__ == "__main__":
    main()
