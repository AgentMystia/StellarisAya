"""Build v29cb from the exact compact M image with two existing-page WORD ranges."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from . import ORIGINAL, angle_product, build, flag_page as pages, fourth_cost, unwind
from .page_roots import require


VERSION = "v29cb"
SOURCE = build.PATCHES/"flag_carry_product.S"
CERT = SOURCE.parents[1]/"evidence/flag-threshold-carry.json"
START, HEAD, HELPER, TAIL = pages.START, pages.HEAD, pages.HELPER, pages.RELAY
EMPTY, SHORT, POP = HEAD-11, HEAD+6, pages.MISS+2
CLEAR, END = TAIL+9, TAIL+13
MORE = HELPER+320
ROOT_END = build.CODE+fourth_cost.PLAN.width


def assemble(tmp):
    subprocess.run(["gcc", "-c", SOURCE.resolve(), "-o", "cb.o"], cwd=tmp, check=True)
    bindings = dict(flag_head=MORE, original_head=HEAD, flag_hit=pages.HIT, flag_miss=CLEAR)
    command = ["ld", "--build-id=none", "-e", "flag_page", "-Ttext", hex(HELPER), "-o", "cb", "cb.o"]
    for symbol, pc in bindings.items():
        command.extend(["--defsym", f"{symbol}={pc:#x}"])
    subprocess.run(command, cwd=tmp, check=True)
    with (tmp/"cb").open("rb") as f:
        elf = ELFFile(f)
        text, = (s for s in elf.iter_sections() if s["sh_flags"] & 2 and s.data_size)
        tail, = elf.get_section_by_name(".symtab").get_symbol_by_name("page_tail")
        require(text["sh_addr"] == elf["e_entry"] == HELPER and text["sh_flags"] == 6 and
                text.name == ".text" and tail["st_value"] == MORE and HELPER+text.data_size < build.LIMIT,
                "linked CB layout")
        return text.data()


def headers(image, elf, stop):
    """Use M's 1,205-byte root range and extend the same final executable page."""
    frame, hdr = (elf.get_section_by_name(k) for k in (".eh_frame", ".eh_frame_hdr"))
    code = elf.get_segment(3)
    require(code["p_type"] == "PT_LOAD" and code["p_flags"] == 5 and
            code["p_offset"] == code["p_vaddr"] == build.RX_START and
            code["p_filesz"] == code["p_memsz"] == ROOT_END-build.RX_START and
            ROOT_END < HELPER < stop < build.LIMIT, "unexpected input code extent")
    index, = (i for i, s in enumerate(elf.iter_segments()) if s["p_type"] == "PT_GNU_EH_FRAME")
    seg = elf.get_segment(index)
    require(seg["p_vaddr"] == seg["p_offset"] == hdr["sh_addr"] == hdr["sh_offset"] and
            seg["p_memsz"] == seg["p_filesz"] == hdr.data_size and
            hdr["sh_addr"]+hdr.data_size == pages.CIE-4 and
            frame["sh_addr"] == frame["sh_offset"] == pages.CIE, "unexpected input index")
    for i, length in ((3, stop-build.RX_START), (index, hdr.data_size+8)):
        pack_into("<QQ", image, elf["e_phoff"]+i*elf["e_phentsize"]+32, length, length)
    def where(s):
        return elf["e_shoff"]+elf.get_section_index(s.name)*elf["e_shentsize"]
    pack_into("<Q", image, where(hdr)+32, hdr.data_size+8)
    pack_into("<QQQ", image, where(frame)+16, pages.CIE+8, pages.CIE+8, frame.data_size-8)


def encode(parent, code):
    require(__debug__ and build.digest(parent) == angle_product.PRODUCT and
            not any(parent[ROOT_END:build.LIMIT]), "expected compact M")
    cert = json.loads(CERT.read_bytes())
    require(build.digest(code) == cert["helper"] and cert["stock"] == ORIGINAL, "different page helper")
    image = bytearray(parent)
    image[EMPTY+1] = CLEAR-EMPTY-2
    image[SHORT:POP] = bytes.fromhex("48ffc0 38c1 7ff3 29c8 7212")
    image[TAIL:CLEAR] = bytes.fromhex("01c8 39c1 e9")+pack("<i", HELPER-CLEAR)
    image[CLEAR:END] = bytes.fromhex("31c0 eb")+bytes([(POP-END) % 256])
    image[HELPER:HELPER+len(code)] = code
    require(build.digest(image[START:END]) == cert["predicate"], "different country predicate")
    elf = ELFFile(BytesIO(parent))
    headers(image, elf, HELPER+len(code))
    # The additional CFA row starts at TAIL. Extend its range through the
    # final JMP back to the stock POP. The next original frame is untouched.
    pages.frames(image, parent, elf, len(code))
    slot = pages.EXTENDED-4
    rel, size = unpack_from("<iI", image, slot+8)
    require(slot+8+rel == START and size == TAIL+5-START, "unexpected relay FDE")
    pack_into("<I", image, slot+12, END-START)
    require(len(image) == len(parent) and dict(unwind.index(ELFFile(BytesIO(image))))[START] == slot,
            "frame index or file length")
    return bytes(image)


def write(parent, folder):
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        code = assemble(Path(tmp))
    image = encode(parent, code)
    product = folder/"stellaris"
    with product.open("xb") as f:
        f.write(image)
    product.chmod(0o500)
    require(product.read_bytes() == image, "incomplete product")
    manifest = dict(version=VERSION, original=ORIGINAL, parent=angle_product.PRODUCT,
                    sha256=build.digest(image), size=len(image), code=[HELPER, HELPER+len(code)],
                    source=build.digest(SOURCE.read_bytes()), base_source=build.digest(pages.SOURCE.read_bytes()),
                    predicate=build.digest(image[START:END]), helper=build.digest(code),
                    tail=[TAIL, END], proof=build.digest(CERT.read_bytes()))
    with (folder/"manifest.json").open("x") as f:
        print(json.dumps(manifest, sort_keys=True, indent=1), file=f)
    return image


def build_from_stock(raw, folder):
    require(__debug__ and build.digest(raw) == ORIGINAL, "expected Linux 27144646")
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        parent = angle_product.build_from_stock(raw, Path(tmp)/"M")
        return write(parent, folder)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("folder", type=Path)
    args = cli.parse_args()
    blob = build_from_stock(args.stock.read_bytes(), args.folder)
    print(VERSION, build.digest(blob), len(blob))
