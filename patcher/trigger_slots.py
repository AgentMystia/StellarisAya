"""Static filter for zero-mask trigger classes in the pinned x86-64 ELF.

The runtime test uses the complete distance from the start of .data.rel.ro.
The bucket calculation only selects which full key to compare. An unlisted
class, collision or out-of-range pointer takes the ordinary validation call.
"""
import io
import struct

from elftools.elf.elffile import ELFFile


FIRST = 0x44E9A10
LIMIT = 0x47C6000
FACTOR = 0xF75DF30D
EMPTY = 0xFFFFFFFF


def index(offset):
    return ((offset * FACTOR) & 0xFFFFFFFF) >> 24


def candidates(raw):
    elf = ELFFile(io.BytesIO(raw))
    region = elf.get_section_by_name(".data.rel.ro")
    assert region["sh_addr"] == FIRST and region["sh_offset"] == FIRST - 4096
    relro, = [s for s in elf.iter_segments() if s["p_type"] == "PT_GNU_RELRO"]
    assert relro["p_vaddr"] <= FIRST
    assert LIMIT <= (relro["p_vaddr"] + relro["p_memsz"]) // 4096 * 4096
    size = region["sh_size"]
    assert FIRST + size <= LIMIT
    # R_X86_64_RELATIVE has symbol zero. The loader adds only the image base.
    reloc = {address: addend for address, kind, addend in
             struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if kind == 8 and FIRST <= address < FIRST + size}

    def slot(address):
        word, = struct.unpack_from("<Q", raw, address - 4096)
        return word if reloc.get(address) == word else None

    choices = {}
    for ptr in range(FIRST, FIRST + size - 0xC0, 8):
        if slot(ptr + 0x10) == 0x1248F30 and slot(ptr + 0xC0) == 0x1249A50:
            getter = slot(ptr + 0x78)
            if not getter or not 0x800000 <= getter <= 0x382965E:
                # External or pure virtual slots always take the native call.
                getter = 0
            choices[ptr] = getter
    assert len(choices) == 1197
    return choices


def generate(raw):
    allowed = [ptr for ptr, getter in candidates(raw).items()
               if getter and raw[getter:getter+3] == b"\x31\xc0\xc3"]
    assert len(allowed) == 137
    slots = [EMPTY] * 256
    # Try 16,000 32-bit multipliers from random.Random(27144646) in order
    # and take the first with maximal occupancy. The resulting constant is
    # pinned above. Prefer the lower address on a collision.
    for ptr in reversed(allowed):
        delta = ptr - FIRST
        slots[index(delta)] = delta
    assert sum(value != EMPTY for value in slots) == 122
    return slots


def write(raw, directory):
    rows = generate(raw)
    text = (f"#define TRIGGER_FACTOR {FACTOR:#x}\n"
            f"#define MAX_TRIGGER_OFFSET {LIMIT - FIRST - 0xc8:#x}\n"
            + "\n".join(f"    .long {v:#x}" for v in rows))
    (directory / "trigger_slots.inc").write_text(text + "\n")
