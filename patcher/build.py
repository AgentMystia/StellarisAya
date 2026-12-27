"""Link the 27144646-only replacements and emit a new, offline ELF under build/."""

import hashlib
import io
import json
import os
import struct
import subprocess
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

from . import ORIGINAL as SHA
from . import CURRENT_BUILDS, PRECISE_BUILDS, SERIAL_BUILDS, SIMD_BUILDS, SINGLE_PASS_BUILDS, STACK_BUILDS
from . import trigger_slots, unwind

PATCHES = Path(__file__).resolve().parents[1] / "patches"
RX_START, RX_END, CODE, LIMIT = 0x800000, 0x3829661, 0x3829680, 0x382A000
# name: (feature, original start, exclusive replaced end, found, absent)
SITES = {
    "rarity": ("rarity", 0x10761B7, 0x1076230, 0x1076230, 0x1076240),
    "econ_category": ("economy", 0xDE0A90, 0xDE0A95, 0xDE0AB3, 0xDE0AEF),
    "econ_resource": ("economy", 0xDE1AE0, 0xDE1AE5, 0xDE1B03, 0xDE1B3C),
    "combine": ("modifiers", 0xA37DD0, 0xA37DD5, 0xA37DE3, 0xA37D20),
    "scale": ("modifiers", 0xA38010, 0xA38019, 0xA38109, 0xA38022),
    "ship_a": ("modifiers", 0x1CA2B00, 0x1CA2B05, 0x1CA2B15, 0x1CA2B53),
    "ship_b": ("modifiers", 0x1CA2C00, 0x1CA2C05, 0x1CA2C3F, 0x1CA2C74),
    "flag": ("flags", 0x2D7F2F0, 0x2D7F2F6, 0x2D7F307, 0x2D7F2FF),
    "cap_dd": ("capacity", 0x14E7AE0, 0x14E7AE7, 0x14E7B20, 0x14E7B5D),
    "cap_de": ("capacity", 0x14E7C60, 0x14E7C67, 0x14E7CE0, 0x14E7C72),
    "cap_fc": ("capacity", 0x14E78D0, 0x14E78D7, 0x14E78E8, 0x14E791D),
    "cap_179": ("capacity", 0x14E7EF0, 0x14E7EF7, 0x14E7F08, 0x14E7F66),
    "cost_1": ("costs", 0x15290B0, 0x15290B9, 0x15292CB, 0x15290C2),
    "cost_2": ("costs", 0x12C1B10, 0x12C1B15, 0x12C1B2D, 0x12C1B6A),
    "cost_3": ("costs", 0x12E8930, 0x12E8939, 0x12E8B4B, 0x12E8942),
    "cost_4": ("costs", 0x12E8370, 0x12E837A, 0x12E856E, 0x12E8383),
    "cost_5": ("costs", 0x1528DD0, 0x1528DD5, 0x1528DE5, 0x1528E27),
    "append": ("append", 0xA2AE3B, 0xA2AE43, 0xA2AE5F, 0xA2AE43),
    "extract": ("append", 0xA2AE16, 0xA2AE24, 0xA2AE24, 0xA2AE24),
    "filter": ("filter", 0xA2ADF6, 0xA2ADFF, 0xA2AFA8, 0xA2AE0D),
    "link": ("links", 0xA2B113, 0xA2B11C, 0xA2B13A, 0xA2B11C),
    "mark_merge": ("mark", 0xA37D66, 0xA37D71, 0xA37D71, 0xA37D71),
    "mark_scale": ("mark", 0xA380F9, 0xA38104, 0xA38104, 0xA38104),
    "root_a": ("roots", 0x1C2C703, 0x1C2C709, 0x1C2C709, 0x1C2C709),
    "root_b": ("roots", 0x1C2BB68, 0x1C2BB6E, 0x1C2BB6E, 0x1C2BB6E),
    "root_c": ("roots", 0x1C2CC61, 0x1C2CC67, 0x1C2CC67, 0x1C2CC67),
    "retain": ("retain", 0xA2B0D9, 0xA2B0E8, 0xA2B0D0, 0xA2B0E8),
    "validate": ("validate", 0x1248F82, 0x1248F88, 0x1248F9B, 0x1248F88),
    "visibility": ("visibility", 0x3613730, 0x3613735, 0x3613747, 0x3613735),
    "merge_append": ("merge_append", 0xA37D20, 0xA37D25, 0xA37D51, 0xA37D25),
    "release_hint": ("read_ahead", 0xE9D770, 0xE9D777, 0xE9D77D, 0xE9D777),
    "update_hint": ("ui_hint", 0x360DA39, 0x360DA41, 0x360DA30, 0x360DA43),
    "and_child": ("logic", 0x124AE87, 0x124AE8D, 0x124AE90, 0x124AE8D),
    "or_head": ("logic", 0x2D753DA, 0x2D753E1, 0x2D753E4, 0x2D753E1),
    "or_next": ("logic", 0x2D75408, 0x2D75411, 0x2D75414, 0x2D75411),
}
SERIAL_SCANS = {
    "scan_11e3870": ("serial_scans", 0x11E3870, 0x11E3875, 0x11E3892, 0x11E387E),
    "scan_148fd70": ("serial_scans", 0x148FD70, 0x148FD79, 0x148FB7D, 0x148FB8D),
    "scan_e9dff0": ("serial_scans", 0xE9DFF0, 0xE9DFF5, 0xE9E032, 0xE9E073),
    "scan_1730e70": ("serial_scans", 0x1730E70, 0x1730E76, 0x1730E89, 0x1730E7F),
    "scan_1a85ce0": ("serial_scans", 0x1A85CE0, 0x1A85CE7, 0x1A85D20, 0x1A85D54),
    "scan_13777f0": ("serial_scans", 0x13777F0, 0x13777F6, 0x137780B, 0x1377839),
    "scan_1436e80": ("serial_scans", 0x1436E80, 0x1436E86, 0x1436EA0, 0x1436E8F),
    "scan_1802450": ("serial_scans", 0x1802450, 0x180245A, 0x1802E90, 0x1802463),
    "scan_1a85850": ("serial_scans", 0x1A85850, 0x1A85857, 0x1A85868, 0x1A8589D),
    "scan_1802d40": ("serial_scans", 0x1802D40, 0x1802D4A, 0x1802F93, 0x1802D53),
    "scan_f6bb00": ("serial_scans", 0xF6BB00, 0xF6BB06, 0xF6BB15, 0xF6BB47),
    "scan_1a85990": ("serial_scans", 0x1A85990, 0x1A85997, 0x1A859F0, 0x1A859A2),
    "scan_de0710": ("serial_scans", 0xDE0710, 0xDE0715, 0xDE0725, 0xDE074D),
    "scan_fc3ec0": ("serial_scans", 0xFC3EC0, 0xFC3EC5, 0xFC3ED5, 0xFC3EFD),
    "scan_1c24b10": ("serial_scans", 0x1C24B10, 0x1C24B17, 0x1C24B24, 0x1C24B5E),
    "scan_de93f0": ("serial_scans", 0xDE93F0, 0xDE93F5, 0xDE9405, 0xDE942D),
    "scan_1446530": ("serial_scans", 0x1446530, 0x1446537, 0x1446548, 0x144657A),
    "scan_deafa0": ("serial_scans", 0xDEAFA0, 0xDEAFA5, 0xDEAFB5, 0xDEAFDD),
    "scan_fc1ce0": ("serial_scans", 0xFC1CE0, 0xFC1CE5, 0xFC1CF5, 0xFC1D1D),
    "scan_1a02cf0": ("serial_scans", 0x1A02CF0, 0x1A02CF5, 0x1A02D61, 0x1A02DE5),
}
# Kept outside SITES: the historical evidence files enumerate the v11 sites.
# This later read-ahead replaces the v11 hint with a page-guarded design.
UI_PREFETCH = {"update_prefetch": ("ui_prefetch", 0x360DA39, 0x360DA49, 0x360DA30, 0x360DA49)}
PRECISE_SCANS = {name:site for name,site in SITES.items()
                 if site[0] in ("economy","modifiers","capacity","costs","flags")} | SERIAL_SCANS
DIS = Cs(CS_ARCH_X86, CS_MODE_64)


def digest(b):
    return hashlib.sha256(b).hexdigest()


ORDERED = frozenset({"direct_merge", "field_stores", "guard_hint", "ordered_copy"})
# trigger_prefetch was measured as a regression on the 2310 pair benchmark
# and is therefore not part of the default candidate. The assembly and its
# structural checks remain available for a future, separately measured build.
V11 = frozenset({"direct_merge", "field_stores", "guard_hint", "ordered_copy",
                 "fast_copy", "child_prefetch"})


def compile_code(folder, active, sites, options=frozenset()):
    script = [
        "null_link = 0x47c75f0;",
        "visible_getter = 0x1e9bd00;",
        "definition_table = 0x47c7538;",
        "profile_enabled = 0x551b2c0;",
        f"vtable_start = {trigger_slots.FIRST:#x};",
        "name_identity = 0xa28530;",
        "static_retain = 0xa35020;",
        "static_release = 0xa35030;",
    ]
    for name, (_, a, b, yes, no) in sites.items():
        script += [f"{name}_hit = {yes:#x}; {name}_miss = {no:#x};"]
    script += ["SECTIONS {"]
    for name, (_, a, b, *_) in sorted(sites.items(), key=lambda e: e[1][1]):
        script.append(f".site_{name} {a:#x} : {{ KEEP(*(.site_{name})) }}")
    script += [
        f".extra {CODE:#x} : {{ *(.text .text.*) *(.rodata .rodata.*) }}",
        f".fast {unwind.FAST:#x} : {{ *(.fast) }}",
        f".eh_frame {unwind.META:#x} : {{ KEEP(*(.eh_frame)) }}",
        "/DISCARD/ : { *(.note.GNU-stack) *(.comment) }",
        "}",
    ]
    (folder / "layout.ld").write_text("\n".join(script) + "\n")

    def run(*args):
        subprocess.run(args, cwd=folder, check=True)

    objs = ["loops.o"]
    run(
        "gcc",
        "-c",
        "-fPIC",
        "-I.",
        *["-D" + f.upper() for f in sorted(active | options)],
        PATCHES / "loops.S",
        "-o",
        objs[0],
    )
    if "rarity" in active:
        run(
            "g++",
            "-std=c++20",
            "-O2",
            "-fPIC",
            "-fno-builtin",
            "-fno-exceptions",
            "-fasynchronous-unwind-tables",
            "-fno-stack-protector",
            "-fno-rtti",
            "-fno-fast-math",
            "-ffp-contract=off",
            "-falign-functions=16",
            "-falign-jumps=16",
            "-falign-loops=16",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            PATCHES / "rarity.cpp",
            "-o",
            "rarity.o",
        )
        objs.append("rarity.o")
    run("ld", "--build-id=none", "--no-undefined", "-T", "layout.ld", "-o", "patch.elf", *objs)
    linked = ELFFile(io.BytesIO((folder / "patch.elf").read_bytes()))
    chunks = {}
    for s in linked.iter_sections():
        if not (s["sh_flags"] & 2 and s.data_size) or s.name == ".eh_frame":
            continue
        if s.name not in {".extra", ".fast", *[".site_" + n for n in sites]} or s["sh_flags"] & 1:
            raise ValueError(f"unexpected allocated section {s.name}")
        chunks[s.name] = (s["sh_addr"], s.data())
    return chunks, linked


def make(folder, raw, *, ordered=False, v11=False, merge_prefetch=False, ui_prefetch=0):
    """Compile every supported site in a caller-owned temporary directory."""
    if ordered and v11:
        raise ValueError("Choose at most one ordered variant")
    if merge_prefetch and v11 not in ("v13", "v17"):
        raise ValueError("The merge prefetch is only defined for v13/v17")
    if ui_prefetch and (v11 != "v17" or not 1 <= ui_prefetch <= 510):
        raise ValueError("The window read-ahead needs v17 and 1..510 rows")
    if digest(raw) != SHA:
        raise ValueError("Unsupported original SHA-256")
    sites = {k:v for k,v in SITES.items() if not (ordered or v11) or v[0] != "mark"}
    if v11 in SERIAL_BUILDS:
        sites.update(SERIAL_SCANS)
    active = {site[0] for site in sites.values()}
    options = V11 if v11 else ORDERED if ordered else frozenset()
    if v11 in STACK_BUILDS:
        del sites["extract"]  # leave the original stack snapshot intact
        options = options | {"stack_guard"}
    if v11 in CURRENT_BUILDS:
        del sites["update_hint"]
        active.remove("ui_hint")
        options = options | {"current_rows"}
    if v11 in PRECISE_BUILDS:
        options = (options - {"child_prefetch","direct_merge"}) | {"precise_reads"}
    if v11 in SIMD_BUILDS:
        options = options | {"simd_scans"}
    if v11 in SINGLE_PASS_BUILDS:
        options = options | {"single_pass"}
    if v11 in ("v19", "v20"):
        options = options | {"ordered_flag"}
    if v11 == "v20":
        options = options | {"quad_scans"}
    if merge_prefetch:
        options = options | {"MERGE_PREFETCH"}
    if ui_prefetch:
        # The window-update loop re-enters the original JNE with the stock
        # flags; the read-ahead slot is guarded by the declared end and the
        # page of the slot just read. The page must stay in the same 4 KiB.
        sites.update(UI_PREFETCH)
        active.add("ui_prefetch")
        options = options | {"UI_PREFETCH", f"PREFETCH_ROWS={ui_prefetch}"}
    fast_limit = 16384 if v11 in SIMD_BUILDS else 8192 if v11 else 4096
    return _emit(folder, raw, sites, active, options, fast_limit)


def _emit(folder, raw, sites, active, options, fast_limit):
    elf = ELFFile(io.BytesIO(raw))
    frames = unwind.directives(elf, sites, folder / "frames.inc")
    if "validate" in active:
        trigger_slots.write(raw, folder)
    chunks, linked = compile_code(folder, active, sites, options)
    modified = bytearray(raw)
    regions = []

    def edit(name, a, payload):
        end = a + len(payload)
        if end > len(raw) or any(a < r["end"] and end > r["start"] for r in regions):
            raise ValueError(name)
        regions.append(
            dict(name=name, start=a, end=end, old_sha=digest(raw[a:end]), new_sha=digest(payload))
        )
        modified[a:end] = payload

    for name, (_, a, b, *_) in sites.items():
        start, code = chunks.pop(".site_" + name)
        if a != start or len(code) > b - a or sum(i.size for i in DIS.disasm(raw[a:b], a)) != b - a:
            raise ValueError(f"{name}: instruction or length boundary {len(code)} vs {b - a}")
        edit(name, a, code.ljust(b - a, b"\x90"))
    start, extra = chunks.pop(".extra")
    fast_start, fast = chunks.pop(".fast")
    assert fast_start == unwind.FAST and 0 < len(fast) <= fast_limit
    if chunks or start != CODE or CODE + len(extra) > LIMIT or any(raw[RX_END:LIMIT]):
        raise ValueError(f"no verified RX tail for {len(extra)} bytes")
    # Existing small helpers remain in the original RX tail. The additional
    # page is mapped separately, leaving all existing page permissions intact.
    (rx,) = [
        i
        for i, s in enumerate(elf.iter_segments())
        if s["p_type"] == "PT_LOAD" and s["p_flags"] == 5
    ]
    s = elf.get_segment(rx)
    if (
        s["p_offset"] != RX_START
        or s["p_vaddr"] != RX_START
        or s["p_filesz"] != RX_END - RX_START
        or s["p_memsz"] != s["p_filesz"]
    ):
        raise ValueError("unexpected RX segment")
    size = CODE + len(extra) - RX_START
    # Stage the RX length for the relocated program header table. unwind.add
    # restores the original table before recording the final byte ranges.
    struct.pack_into("<QQ", modified, elf["e_phoff"] + rx * elf["e_phentsize"] + 32, size, size)
    edit("kernels", CODE, extra)
    unwind_table = unwind.add(modified, elf, linked, frames, CODE, len(extra))
    end = unwind.PHDR + (elf["e_phnum"] + 1) * elf["e_phentsize"]
    for name, a, b in [("phoff", 32, 40), ("phnum", 56, 58), ("phdr", unwind.PHDR, end)]:
        regions.append(dict(name=name, start=a, end=b,
                            old_sha=digest(raw[a:b]), new_sha=digest(modified[a:b])))
    manifest = dict(
        original=SHA,
        sha256=digest(modified),
        features=sorted(active),
        regions=regions,
        unwind=unwind_table,
        fast=dict(address=fast_start, size=len(fast), sha256=digest(fast)),
        compiler=subprocess.check_output(["g++", "-dumpfullversion"], text=True).strip(),
    )
    if "validate" in active:
        symbol, = linked.get_section_by_name(".symtab").get_symbol_by_name("eligible")
        index = struct.pack("<256I", *trigger_slots.generate(raw))
        location = symbol["st_value"]
        assert modified[location:location + len(index)] == index
        manifest["trigger_index"] = dict(address=location, bytes=len(index), sha256=digest(index),
                                         base=trigger_slots.FIRST, factor=trigger_slots.FACTOR)
    if options:
        manifest["options"] = sorted(options)
    for name, payload in [
        ("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode()),
        ("stellaris", modified),
    ]:
        tmp = folder / (name + ".tmp")
        with tmp.open("xb") as f:
            f.write(payload)
        tmp.chmod(0o500 if name == "stellaris" else 0o400)
        os.replace(tmp, folder / name)
    print(
        "Built",
        sorted(active),
        "sites",
        len(sites),
        "RX tail",
        len(extra),
        "RX page",
        len(fast),
        "sha256",
        manifest["sha256"],
    )
