"""Prove that the in-process comparison actually fails on wrong live results.

All faults are made exclusively in a private Unicorn copy. Nothing faulty is
written to disk or launched on the host.
"""

import json
import random
import struct

from elftools.elf.elffile import ELFFile

from . import blocks
from .blocks import END, REG, B, Guest


def verify(folder, where):
    counters = json.loads((where / "counts.json").read_text())
    with (where / "check.elf").open("rb") as f:
        sym = {
            s.name: s["st_value"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()
        }
    data = (where / "stellaris").read_bytes()

    def fail_test(name, location, bytes_, operation):
        g = Guest(data)
        g.uc.mem_write(B + location, bytes_)
        try:
            operation(g)
        except RuntimeError:
            pc = g.uc.reg_read(REG["rip"]) - B
            count = struct.unpack("<Q", g.uc.mem_read(B + counters[name] + 16, 8))[0]
            assert count == 1 and bytes(g.uc.mem_read(B + pc, 2)) == b"\x0f\x0b", (
                name,
                count,
                hex(pc),
            )
            print("detected", name, "at", hex(pc))
        else:
            raise AssertionError(name + " fault went unnoticed")

    # A wrong implementation that misses a present key.
    def array(g):
        g.configure("econ_category")
        g.uc.mem_write(END - 64, struct.pack("<16I", *range(16)))
        regs = blocks.registers(random.Random(42))
        regs.update(rcx=64, rdx=0, rsi=END - 64, rbp=3)
        g.run(regs)

    loc = sym["kernel_econ_category"]
    fail_test(
        "econ_category",
        loc,
        b"\x48\x89\xca\xe9" + struct.pack("<i", sym["miss_econ_category"] - loc - 8),
        array,
    )
    # An unexplained miss in the name search.
    with (folder / "patch.elf").open("rb") as f:
        loc = (
            ELFFile(f)
            .get_section_by_name(".symtab")
            .get_symbol_by_name("first_named")[0]["st_value"]
        )
    fail_test("rarity", loc, b"\x31\xc0\xc3", lambda g: blocks.test_names([g], 0, 42))
    # A paired append that corrupts an ID after writing it.
    loc = sym["kernel_append"]
    part = data[loc : loc + 95]
    store = part.index(b"\x89\x0c\xb7")  # [rdi+rsi*4] <- ecx
    fail_test("append", loc + store, b"\x89\x14\xb7", lambda g: blocks.test_append([g], 8, 42))
    # An incorrect signed key in the comparison of the extraction block.
    if "extract" in counters:
        loc = sym["enter_extract"]
        with (where / "check.elf").open("rb") as f:
            raw = ELFFile(f).get_section_by_name(".text").data()
        i = raw.index(b"\x48\x63\xc9", loc - 0x5900000)
        fail_test(
            "extract", 0x5900000 + i, b"\x31\xc9\x90", lambda g: blocks.test_extract([g], 8, 42)
        )
