"""Compare the first unreadable word after the same release of a private test page."""
from collections import Counter
from io import BytesIO
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import unicorn as uc
from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL, build
from . import blocks, flag_page_native as native, flag_remainder as rem, flag_threshold_carry as carry
from .stock_closure import PRODUCT
from .root_flow import require

PLAN = Path(__file__).resolve().parents[1]/"benchmarks/page-lifetime-plan.zh-CN.md"
DRIVER = Path(__file__).with_suffix(".cpp")
LENGTHS = (*range(2, 514), 1024, 2047, 2048, 65535, 0x7fffffff)
OFFSETS = (4094, 4093, 0, 1, 3680, 4078, 4079, 4092)
NAMES = ("rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags "
         "err trap segments address code").split()
START = native.END-4096
PARENT = "a1b51cd5bb4695e89cda560a4ae5266f0a3aa81086ade6e69add433f614bc608"


def native_call(folder, raw, other, parent):
    require((build.digest(raw), build.digest(other)) == (ORIGINAL, PRODUCT), "wrong executables")
    require(raw[rem.HEAD:rem.HEAD+6] == other[rem.HEAD:rem.HEAD+6] == bytes.fromhex("66391c427411"),
            "different initial read")
    require(build.digest(parent) == PARENT, "different v28m")
    for data in (raw, parent):
        elf = ELFFile(BytesIO(data))
        end = rem.TAIL+13
        seg, = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD" and
                p["p_vaddr"] <= rem.START < end <= p["p_vaddr"]+p["p_filesz"]]
        require(seg["p_flags"] == 5 and seg["p_offset"] == seg["p_vaddr"] and
                data[rem.START:end] == raw[rem.START:end], "not the original country scan")
    common, split, _ = native.BASE_SOURCE.read_text().partition("static void capture(")
    require(split and "fields[22]" in common, "changed native environment")
    helper = folder/"driver.cpp"
    source = DRIVER.read_text()
    before, marker, tail = source.partition("static void exercise(")
    require(marker and "static void capture(" in before, "incomplete driver")
    helper.write_text(common+source)
    body = folder/"exercise.cpp"
    body.write_text(marker+tail)
    with patch.object(native, "BASE_SOURCE", helper), patch.object(native, "SOURCE", body):
        results = [native.process(folder/tag, image, width)
                   for tag, image, width in (("A", raw, 0), ("J", other, carry.WIDTH), ("M", parent, 0))]
    return results


def simulation(data):
    """Restart the same two final guest images at the common post-CMP boundary."""
    g = rem.guest(data)
    u = g.uc
    u.mem_map(START, 4096, uc.UC_PROT_READ)
    u.mem_map(START+4096, 4096, uc.UC_PROT_NONE)
    failed = []

    def fail(vm, access, address, size, value, user):
        failed.append((access, address, size))
        return False

    u.hook_add(uc.UC_HOOK_MEM_READ_PROT, fail)
    origin = u.context_save()

    def run(n, off, record):
        failed.clear()
        u.context_restore(origin)
        u.mem_protect(START, 4096, uc.UC_PROT_READ)
        for name, value in zip(NAMES[:15], (0, 0x9867, n, START+off, 12, 13, 14, *range(19, 27)), strict=True):
            u.reg_write(blocks.REG[name], value)
        u.reg_write(blocks.REG["eflags"], 0x202)
        g.trace.clear()
        u.emu_start(blocks.B+rem.HEAD, 0, count=1)
        require(g.trace == [(uc.UC_MEM_READ, START+off, 2)] and
                u.reg_read(blocks.REG["rip"]) == blocks.B+rem.HEAD+4 and
                not u.reg_read(blocks.REG["eflags"]) & 0x40, "wrong first read", n, off, g.trace)
        if off <= 4092:
            u.mem_protect(START, 4096, uc.UC_PROT_NONE)
        try:
            u.emu_start(blocks.B+rem.HEAD+4, 0, count=100)
        except uc.UcError as exc:
            require(exc.errno == uc.UC_ERR_READ_PROT, "unexpected error")
        else:
            raise ValueError("missed read")
        regs = [u.reg_read(blocks.REG[k]) for k in NAMES[:17]]
        regs[15] -= blocks.B
        require(tuple(regs[:16]) == record[:16] and not (regs[16]^record[16]) & 0x8d5,
                "different simulated failure", n, off)
        require(len(failed) == 1 and failed[0][1] == record[20] and
                not any(kind == uc.UC_MEM_WRITE for kind, pos, size in g.trace), "wrong permission failure")
    return run


def schedule(n, off):
    """After one miss, the signed byte comparison takes another direct step iff CL > 1."""
    local = 2 <= (n & 255) < 128
    if off >= 4093 or local:
        return "original"
    return "block" if off <= 4078 else "tail"


def summary(raw, other, parent, directory):
    (a, ai), (j, ji), (m, mi) = native_call(directory, raw, other, parent)
    require(a == m and ai == mi, "unexpected v28m scan")
    a_check, j_check = simulation(raw), simulation(other)
    hist = {"revoked": Counter(), "steady": Counter()}
    first = {}
    replayed = 0
    for (n, off), orig, trial in zip(product(LENGTHS, OFFSETS), a, j, strict=True):
        # With a split word at 4095 the unreadable byte, not the word, starts at 4096.
        where = START+(off+2 if off <= 4092 else 4096)
        expected = (1, 0x9867, n, START+off, 12, 13, 14, *range(19, 27), rem.HEAD)
        kind = "steady" if off >= 4093 else "revoked"
        which = schedule(n, off)
        require(orig[:16] == expected and orig[17:] == trial[17:] and
                orig[18] == 14 and orig[20:] == (where, 2), "first error identity")
        hist[kind][which] += 1
        if which == "original":
            require(orig == trial, "different supposed fallback")
        else:
            require(orig[:2] == trial[:2] and orig[4:15] == trial[4:15], "changed caller state")
            if which == "block":
                require(trial[2:4] == (n-9, START+off+17) and trial[15] == rem.HELPER+0x16,
                        "unexpected block failure")
            else:
                require(trial[:15] == orig[:15] and trial[15] == rem.HELPER+0x157, "unexpected tail failure")
            if which not in first:
                fields = {k: [hex(o), hex(q)] for k, o, q in zip(NAMES, orig, trial, strict=True) if o != q}
                first[which] = dict(count=n, offset=off, fields=fields, address=hex(where),
                                    status=[hex(p[16] & 0x8d5) for p in (orig, trial)])
        if n in (2, 127, 128, 255, 256, 257, 258, 337, 512, 513, 2147483647):
            a_check(n, off, orig)
            j_check(n, off, trial)
            replayed += 1
    require(set(first) == {"block", "tail"}, "missing release counterexample")
    sources = [Path(__file__), PLAN, DRIVER, Path(native.__file__), native.BASE_SOURCE]
    return dict(cases=len(a), simulated_pairs=replayed, results=hist, first=first,
                A=dict(elf=ORIGINAL, **ai), J=dict(elf=PRODUCT, **ji), M=dict(elf=PARENT, **mi),
                fallback=dict(first=hex(rem.START), stop=hex(rem.TAIL+13),
                              digest=build.digest(raw[rem.START:rem.TAIL+13])),
                files={p.name: build.digest(p.read_bytes()) for p in sources})


if __name__ == "__main__":
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__)
    for key in ("stock", "product", "parent"):
        parser.add_argument(key, type=Path)
    opts = parser.parse_args()
    with TemporaryDirectory() as folder:
        result = summary(opts.stock.read_bytes(), opts.product.read_bytes(), opts.parent.read_bytes(), Path(folder))
    print(json.dumps(result, sort_keys=True, indent=1))
