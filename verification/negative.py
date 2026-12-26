"""Prove that the in-process comparison actually fails on wrong live results.

All faults are made in a private byte buffer or a Unicorn copy. Nothing faulty is
written to disk or launched on the host.
"""

import json
from pathlib import Path
import random
import struct

from elftools.elf.elffile import ELFFile

from . import append_alias, blocks, flag_observation, layout, marker_visibility, ordering, retain_flow, search, year
from . import append_caller, exit_cleanup, return_flow, virtual_arguments
from . import command_visibility, load_visibility, return_jumps, stack_argument, dispatch_values, forward_flow
from . import clear_epoch, reader_epoch, ui_tail, merge_sources, merge_chain
from . import application_order, economic_ids, fixed_access, observer_epoch, reader_prefix, reader_suffix
from . import marker_order, marker_projection, marker_reverse, script_flag
from . import entry_flags, fixed_predicates, marker_exception, name_replay, parser_publish, starbase_names
from .blocks import END, REG, B, Guest


def verify(folder, where, original):
    scans = {name: blocks.patch.SITES[name] for name in blocks.ARG}
    product = (folder / "stellaris").read_bytes()
    rejected = search.negative(layout.dis, original, product, scans)
    print("rejected damaged lookup loops", rejected)
    print("rejected damaged retain paths", retain_flow.negative(original, product))
    evidence = Path(__file__).resolve().parents[1] / "evidence"
    for key, module in (("append-alias", append_alias), ("flag-observation", flag_observation),
                        ("marker-visibility", marker_visibility)):
        result = module.verify(original, product)
        if result != json.loads((evidence / (key + ".json")).read_text()):
            raise ValueError("different conditional evidence", key)
    print("Reproduced the conditional marker counterexample. Real scheduling remains unproved.")
    ordering.verify(original, product)
    for name,module in (("marker-order",marker_order),("marker-projection",marker_projection)):
        if module.verify() != ordering.evidence(name):
            raise ValueError("different publication evidence",name)
        print("Checked",name,"with the witness and proof controls.")
    for name,module in (("append-caller",append_caller),("exit-cleanup",exit_cleanup),
                        ("virtual-arguments",virtual_arguments),("return-flow",return_flow),
                        ("command-visibility",command_visibility),("load-visibility",load_visibility),
                        ("return-jumps",return_jumps),("stack-argument",stack_argument),
                        ("dispatch-values",dispatch_values),("forward-flow",forward_flow),
                        ("clear-epoch",clear_epoch),("reader-epoch",reader_epoch),("ui-tail",ui_tail),
                        ("merge-sources",merge_sources),("merge-chain",merge_chain),
                        ("application-order",application_order),("observer-epoch",observer_epoch),
                        ("economic-ids",economic_ids),("reader-prefix",reader_prefix),
                        ("reader-suffix",reader_suffix),("marker-reverse",marker_reverse),
                        ("script-flag",script_flag),("fixed-access",fixed_access),
                        ("fixed-predicates",fixed_predicates),("entry-flags",entry_flags),
                        ("marker-exception",marker_exception),("starbase-names",starbase_names),
                        ("name-replay",name_replay),("parser-publish",parser_publish)):
        if module.verify(original,product) != ordering.evidence(name):
            raise ValueError("different call-chain evidence",name)
        print("Verified",name,"on both images.")
    if entry_flags.verify(original,product,robust=True) != ordering.evidence("entry-robust"):
        raise ValueError("different entry flag report with fresh differences")
    print("Verified entry-robust on both images.")
    del product
    counters = json.loads((where / "counts.json").read_text())
    with (where / "check.elf").open("rb") as f:
        sym = {
            s.name: s["st_value"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()
        }
    data = (where / "stellaris").read_bytes()

    detected = set()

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
            assert name not in detected, name
            detected.add(name)
            print("detected", name, "at", hex(pc))
        else:
            raise AssertionError(name + " fault went unnoticed")

    # Keep the native reference intact. Zero only the vector key of each
    # optimized scan. Two matching lanes, no zero entries, no scalar tail.
    # The true answer must be lane 3, including for the literal capacity IDs.
    for name, (src, key, off, end) in blocks.ARG.items():
        if name not in counters:
            continue
        width = 2 if name == "flag" else 4
        needle = key if isinstance(key, int) else 0x8005
        raw = b"".join((needle if i in (3, 14) else 1).to_bytes(width, "little")
                       for i in range(16))
        regs = blocks.registers(random.Random(42))
        regs.update({src: END - len(raw), off: 0, end: 16 if width == 2 else 64})
        if isinstance(key, str):
            regs[key] = needle

        def array(g):
            g.configure(name)
            g.uc.mem_write(END - len(raw), raw)
            return g.run(regs)

        intact = Guest(data)
        assert array(intact) == blocks.patch.SITES[name][3]
        assert intact.uc.reg_read(REG[off]) == (3 if width == 2 else 12)
        start = sym["kernel_" + name]
        instruction = next(i for i in blocks.patch.DIS.disasm(data[start:start+64], start)
                           if i.mnemonic == "movd" and i.op_str.startswith("xmm0, "))
        fault = bytes.fromhex("66 0f ef c0")  # pxor xmm0, xmm0
        assert instruction.size >= len(fault)
        fail_test(name, instruction.address, fault.ljust(instruction.size, b"\x90"), array)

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
    year.negative(data, sym, counters, fail_test)
    assert detected == set(counters) == set(blocks.patch.SITES), ("fault coverage", detected)
    print("confirmed independent mismatch traps at", len(detected), "sites")
