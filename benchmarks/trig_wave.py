"""Isolated Wave test code. Never writes a game image."""
from io import BytesIO
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from verification.root_flow import require
from . import band_trig_check as angles
from .motion_parent import compile_fixture, offset, sha, sha_file


SOURCE = Path(__file__).with_suffix(".S")
CAPTURE = SOURCE.with_name("trig_capture.S")
DRIVER = SOURCE.with_name("trig_capture.cpp")
ENTRY, END = angles.HELPERS["quarter_wave"]
START, STOP = 0x34920d8, 0x3492137
SECOND, FOURTH, EXIT = 0x349217a, 0x34921d0, 0x34922ca
STOCK = angles.SOURCES["stock"]


def assemble(work):
    obj, binary = work/"wave.o", work/"wave.bin"
    subprocess.run(["gcc", "-c", SOURCE, "-o", obj], check=True)
    elf = ELFFile(BytesIO(obj.read_bytes()))
    require(elf.get_section_by_name(".rela.text") is None and
            elf.get_section_by_name(".rel.text") is None, "unresolved instruction")
    subprocess.run(["objcopy", "--only-section=.text", "-O", "binary", obj, binary], check=True)
    block = binary.read_bytes()
    require(len(block) == STOP-START == 95 and elf.get_section_by_name(".text").data() == block,
            "different local interval")
    return block


def fixture(work, raw, block):
    """Map matched 610-byte functions one page apart with the same call site."""
    page = ENTRY & -4096
    path = STOCK.resolve()
    for name in (path, work):
        require(not any(c in str(name) for c in ('"', "\\", "\n")), "bad path")
    source, program = work/"pair.S", work/"pair"
    body = ['.section .waves,"ax",@progbits', f".org {ENTRY-page},0xcc",
            ".global stock", "stock:", f'.incbin "{path}",{ENTRY},{END-ENTRY}',
            f".org {ENTRY-page+4096},0xcc", ".global trial", "trial:",
            f'.incbin "{path}",{ENTRY},{START-ENTRY}', f'.incbin "{work}/wave.bin"',
            f'.incbin "{path}",{STOP},{END-STOP}', '.section .note.GNU-stack,"",@progbits']
    source.write_text("\n".join(body)+"\n")
    subprocess.run(["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-no-pie", "-fno-pie", "-Wl,--build-id=none", f"-Wl,--section-start=.waves={page:#x}",
                    DRIVER, CAPTURE, source, "-o", program], check=True)
    binary = program.read_bytes()
    linked = ELFFile(BytesIO(binary))
    baseline = ELFFile(BytesIO(raw))
    require(offset(baseline, ENTRY, END, 5) == ENTRY, "original helper mapping")
    active = raw[ENTRY:START] + block + raw[STOP:END]
    for symbol, address, expected in (("stock", ENTRY, raw[ENTRY:END]), ("trial", ENTRY+4096, active)):
        label, = linked.get_section_by_name(".symtab").get_symbol_by_name(symbol)
        pos = offset(linked, address, address+len(expected), 5)
        require(label["st_value"] == address and binary[pos:pos+len(expected)] == expected,
                "different helper code", symbol)
    result = subprocess.run([program], check=True, stdout=subprocess.PIPE)
    counts = list(map(int, result.stdout.split()))
    require(counts == [34853983, 5125, 196608], "wrong native sweep")
    return dict(binary=sha(binary), capture=sha_file(CAPTURE), driver=sha_file(DRIVER),
                inner=counts[0], neighbors=counts[1], additional=counts[2], distance=4096,
                stock=sha(raw[ENTRY:END]), trial=sha(active))


def motion_pair(folder, path, additions, block):
    """Only a compiled, independently linked parent fixture is changed."""
    record = compile_fixture(folder/"base", path, additions)
    require(record["image_sha256"] in (angles.IMAGES["stock"], angles.IMAGES["v25ra"]),
            "unknown parent control")
    (folder/"wave").mkdir(mode=0o700)
    product = folder/"wave/motion"
    updated, pos = update_fixture(folder/"base/motion", product, block)
    require(sha(ELFFile(BytesIO(updated)).get_section_by_name(".text").data()) == record["runner_sha256"],
            "changed native wrapper")
    return dict(original=record, wave=sha(updated), interval=sha(block), position=pos)


def update_fixture(base, product, block):
    original = base.read_bytes()
    elf = ELFFile(BytesIO(original))
    pos = offset(elf, START, STOP, 5)
    require(len(block) == STOP-START and len(original) < 1 << 20, "not an isolated test fixture")
    updated = original[:pos]+block+original[pos+len(block):]
    with product.open("xb") as f:
        f.write(updated)
    product.chmod(0o500)
    checked = ELFFile(BytesIO(product.read_bytes()))
    require(offset(checked, START, STOP, 5) == pos and product.read_bytes() == updated,
            "changed native mapping or bytes")
    return updated, pos
