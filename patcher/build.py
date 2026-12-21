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
from . import unwind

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
}
DIS = Cs(CS_ARCH_X86, CS_MODE_64)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def compile_code(folder, active, sites):
    script = []
    for name, (_, a, b, yes, no) in sites.items():
        script += [f"{name}_hit = {yes:#x}; {name}_miss = {no:#x};"]
    script += ["SECTIONS {"]
    for name, (_, a, b, *_) in sorted(sites.items(), key=lambda e: e[1][1]):
        script.append(f".site_{name} {a:#x} : {{ KEEP(*(.site_{name})) }}")
    script += [
        f".extra {CODE:#x} : {{ *(.text .text.*) *(.rodata .rodata.*) }}",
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
        *["-D" + f.upper() for f in sorted(active)],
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
        if s.name not in {".extra", *[".site_" + n for n in sites]} or s["sh_flags"] & 1:
            raise ValueError(f"unexpected allocated section {s.name}")
        chunks[s.name] = (s["sh_addr"], s.data())
    return chunks, linked


def make(folder, raw):
    """Compile every supported site in a caller-owned temporary directory."""
    if digest(raw) != SHA:
        raise ValueError("Unsupported original SHA-256")
    active = {site[0] for site in SITES.values()}
    sites = SITES
    elf = ELFFile(io.BytesIO(raw))
    frames = unwind.directives(elf, sites, folder / "frames.inc")
    chunks, linked = compile_code(folder, active, sites)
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
    if chunks or start != CODE or CODE + len(extra) > LIMIT or any(raw[RX_END:LIMIT]):
        raise ValueError(f"no verified RX tail for {len(extra)} bytes")
    # The tail of the last executable page is unused. No extra executable
    # page, changed permission, relocation or dynamic loader dependency.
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
    edit("RX length", elf["e_phoff"] + rx * elf["e_phentsize"] + 32, struct.pack("<QQ", size, size))
    edit("kernels", CODE, extra)
    unwind_table = unwind.add(modified, elf, linked, frames, CODE, len(extra))
    manifest = dict(
        original=SHA,
        sha256=digest(modified),
        features=sorted(active),
        regions=regions,
        unwind=unwind_table,
        compiler=subprocess.check_output(["g++", "-dumpfullversion"], text=True).strip(),
    )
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
        "sha256",
        manifest["sha256"],
    )
