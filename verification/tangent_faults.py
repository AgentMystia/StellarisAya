"""Native #DE contexts and independent emulator checks on the linked blocks."""
from io import BytesIO
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from benchmarks import compact_roots as bench
from patcher import inplace
from . import blocks, mutation_refinement_roots as roots
from .root_flow import LOOPS, require


def witnesses():
    """Find an actual #DE for each terminating step in 33..64.

    Bisection is a witness generator. Every proposed result is rechecked
    against stock before it can become a required native observation.
    """
    def crossing(m, steps):
        y = (roots.WORD-m)//2
        for _ in range(steps):
            s = y-m//y
            y = s//2 if s >= 0 else -(abs(s)//2)
            if y <= 0:
                return True
        return False
    result = set()
    for steps in range(32, 64):
        lo, hi = 1, roots.SIGN
        while lo < hi:
            mid = (lo+hi)//2
            if crossing(mid, steps):
                hi = mid
            else:
                lo = mid+1
        n = roots.WORD-lo
        require(bench.calculate(n, "stock") == (None, steps+1), "witness", steps)
        result.add(n)
    result.update(n for n in range(roots.WORD-128, roots.WORD)
                  if bench.calculate(n, "stock")[0] is None)
    require({((n>>31)&1, ((n>>32)&255).bit_count()%2) for n in result} ==
            {(0, 0), (0, 1), (1, 0), (1, 1)}, "CF/PF coverage")
    return sorted(result)


def native(folder, path, values):
    folder.mkdir(mode=0o700)
    image = path.read_bytes()
    asm = [".text", ".global recover"]
    for name in LOOPS:
        asm += [".global "+name, name+":", "push %rbp", "push %rbx", "push %r12",
                "push %r13", "push %r14", "push %r15", "mov %rsp,expected_rsp(%rip)",
                "push %rsi", "popfq", "mov %rdi,%rcx", "mov $11,%ebx", "mov $12,%ebp",
                "mov $13,%r8d", "mov $14,%r9d", "mov $15,%r10d", "mov $16,%r11d",
                "mov $17,%r12d", "mov $18,%r13d", "mov $19,%r14d", "mov $20,%r15d",
                "jmp gate_"+name]
    asm += ["recover:", "pop %r15", "pop %r14", "pop %r13", "pop %r12", "pop %rbx",
            "pop %rbp", "ret", '.section .coords,"ax",@progbits']
    regions = {}
    for name, (_, a, b, _, _) in sorted(inplace.ROOTS.items(), key=lambda x: x[1][1]):
        regions[a] = image[a:b]
        asm += [f".org {a-0x1c2b000},0xcc", "gate_"+name+":", f'.incbin "{path}",{a},{b-a}']
    asm += ['.section .note.GNU-stack,"",@progbits']
    (folder/"fault.S").write_text("\n".join(asm)+"\n")
    source = Path(__file__).resolve().with_name("tangent_roots_native.c")
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-no-pie", "-Wl,--build-id=none",
                    "-Wl,--section-start=.coords=0x1c2b000", source, "fault.S", "-o", "fault"],
                   cwd=folder, check=True)
    elf = ELFFile(BytesIO((folder/"fault").read_bytes()))
    for a, expected in regions.items():
        offset, = elf.address_offsets(a, len(expected))
        elf.stream.seek(offset)
        require(elf.stream.read(len(expected)) == expected, "native #DE bytes", hex(a))
    output = subprocess.check_output([str(folder/"fault")], input=bench.packed(values), timeout=10)
    (folder/"observed.bin").write_bytes(output)
    records = list(struct.iter_unpack("<22Q", output))
    require(len(records) == len(values)*len(LOOPS)*2, "native observations")
    for k, n in enumerate(values):
        for j, (name, (_, _, _, wide, *_)) in enumerate(LOOPS.items()):
            for flags in range(2):
                row = records[6*k+2*j+flags]
                expected = (n, roots.ROOT_LIMIT if name == "root_a" else 11, n, roots.MASK, 0,
                            n, 12, 13, 14, 15 if name == "root_a" else roots.ROOT_LIMIT,
                            0x3af7618 if name == "root_c" else 16, 17, 18, 19, 20, wide+5)
                require(row[:16] == expected and row[17:19] == (0, 0) and row[20] == wide+5,
                        "native #DE context", name, hex(n), row)
                defined = ((n>>31)&1) | (int(((n>>32)&255).bit_count()%2 == 0)<<2)
                require(row[16] & 0xc5 == defined, "native SHR status", name, hex(n))
    return records


def emulate(image, values, control):
    flags = set()
    for site, (r, _, _, wide, *_) in LOOPS.items():
        runner = roots.Run(image, site, iteration_pc=wide+5)
        for n in values:
            for initial in (0x202, 0xad7):
                state = {key: 1 for key in blocks.REG if key != "rip"}
                state.update({r:n, "eflags":initial})
                result = runner.run(state)
                require(result == control.setdefault((site, n, initial), result)
                        and runner.faults == [0] and result["rsi"] == 0, "emulated #DE", site, n)
                flags.add(hex(result["eflags"] & 0x810))
    return sorted(flags)


def audit(folder, paths):
    values = witnesses()
    control, info = {}, {}
    first = None
    for name, path in paths.items():
        rows = native(folder/("native-"+name), path, values)
        if first is None:
            require(name == "stock", "native reference")
            first = rows
        same = rows == first
        require(same, "mismatched native #DE", name)
        info[name] = dict(count=len(rows), equal=same,
                          native_af_of=sorted({hex(r[16] & 0x810) for r in rows}),
                          emulator_af_of=emulate(path.read_bytes(), values, control))
    return dict(witnesses=values, contexts=info)
