"""Compile two economy scans into local, independently linked fixture fragments."""
from bisect import bisect_right
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from struct import pack
import subprocess

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, build, unwind
from . import countdown, scan_refinement as scans
from .register_machine import DIS
from .root_flow import require, take


SITES = {n: build.SITES[n] for n in ("econ_category", "econ_resource")}
BRANCH = dict(econ_category=0xde0a81, econ_resource=0xde1ac3)
CUR = dict(econ_category="rdx", econ_resource="rdi")
SOURCE = build.PATCHES/"economy_dual.S"
STOCK = Path("../../bootstrap/stellaris")
ZERO = 0x3af75e0
# Place both fragments after the 1205-byte D2 area, on the original RX tail page.
AT = dict(econ_category=0x3829b40, econ_resource=0x3829da0)
END = build.LIMIT
WIDTHS = {"B8": 8, "B16": 16}


@dataclass(frozen=True)
class Patch:
    name: str
    width: int
    relay: int
    changes: dict
    body: bytes

    @property
    def start(self):
        return AT[self.name]

    @property
    def head(self):
        return SITES[self.name][1]

    @property
    def stop(self):
        return self.start+len(self.body)

    def projection(self, raw, first, last):
        data = bytearray(raw[first:last])
        for address, new in self.changes.items():
            require(first <= address < address+len(new) <= last, "wrong fixture extent")
            data[address-first:address-first+len(new)] = new
        return bytes(data)

    def code(self, raw):
        origin = self.head
        chunk = raw[origin:origin+9]+self.changes[origin+9]
        return decode(chunk, origin)+decode(self.body, self.start)


def decode(data, at):
    code = list(DIS.disasm(data, at))
    require(code and sum(i.size for i in code) == len(data), "unparsed operation", hex(at))
    return code


def stock():
    raw = STOCK.read_bytes()
    require(build.digest(raw) == ORIGINAL and __debug__, "original 27144646")
    return raw


def layout():
    sections, symbols = [], []
    for n, (_, h, _, hit, miss) in SITES.items():
        sections.append(f".tail_{n} {h+9:#x} : {{ *(.tail_{n}) }}")
        symbols += [f"{n}_read = {h:#x};", f"{n}_empty = {h+25:#x};",
                    f"{n}_hit = {hit:#x};", f"{n}_miss = {miss:#x};"]
    for n in SITES:
        sections.append(f".body_{n} {AT[n]:#x} : {{ *(.body_{n}) }}")
    sections.extend([f".eh_frame {unwind.META:#x} : {{ KEEP(*(.eh_frame)) }}",
                     "/DISCARD/ : { *(.note.GNU-stack) *(.comment) }"])
    return "\n".join([*symbols, f"zero_amount = {ZERO:#x};", "SECTIONS {", *sections, "}"])+"\n"


def upstream(raw):
    """Check all declared constraints against the enclosing instructions."""
    elf = ELFFile(BytesIO(raw))
    frames = unwind.index(elf)
    base, parser = unwind._info(elf)
    details, protected, allowed, code = {}, set(), set(), {}
    for name, (_, pc, _, hit, miss) in SITES.items():
        gate = BRANCH[name]
        seq, spec, stop = countdown.original(raw, name)
        require(stop == pc+16 and spec.cursor == CUR[name] and spec.limit == "rcx" and
                spec.key == "ebp" and spec.base == "rsi" and spec.width == 4, "original scan")
        require(take(DIS, raw, gate-2, "test ecx, ecx", f"jle {pc+16:#x}") == gate+2,
                "original signed count branch")
        require(take(DIS, raw, pc+16, "xor eax, eax", f"lea rcx, [rip + {ZERO-pc-25:#x}]",
                     "cmp rax, qword ptr [rcx]") == pc+28, "empty lookup")
        entry, slot = frames[bisect_right(frames, (pc, 1 << 60))-1]
        fde = parser._parse_entry_at(slot-base)
        body = scans.instructions(raw, entry, entry+fde["address_range"])
        state = unwind._state(fde, pc)
        require(all(unwind._state(fde, p) == state for p in range(gate, pc+28)), "changing frame")
        usage, facts = scans.entry(body, {pc: (spec, stop, hit, miss)}, pc)
        require(facts["positive"] == [hex(gate)] and facts["tested"] == [hex(gate-2)],
                "wrong producer")
        from .inplace_closure import landings
        require(not any(gate <= pad < pc+25 for pad, _ in landings(raw, fde)), "other landing")
        require(any(i.mnemonic == "xor" and i.op_str == "eax, eax" and gate < i.address < pc
                    for i in body), "missing parent zero")
        instructions = {i.address: i for i in body}
        code.update(instructions)
        affected = usage | {p for p in instructions if gate <= p < pc+25}
        protected.update(affected)
        allowed.update({gate, pc+12})
        for i in body:
            if i.mnemonic.startswith("j") and scans.immediate(i) in affected:
                dest = scans.immediate(i)
                require(i.address in (gate, pc+12) or dest <= gate-2, "unexpected interior entry")
                allowed.add(i.address)
        details[name] = dict(upstream=facts, caller=hex(entry), head=hex(pc), cfa=state[0])
    return dict(sites=details, edges=scans.direct(raw, elf, code, protected, allowed))


def assemble(folder, raw, key):
    width = WIDTHS[key]
    folder.mkdir(mode=0o700)
    original = ELFFile(BytesIO(raw))
    state = unwind.directives(original, SITES, folder/"frames.inc")
    (folder/"economy.ld").write_text(layout())
    subprocess.run(["gcc", "-c", "-I.", f"-DWIDTH={width}", SOURCE, "-o", "dual.o"], cwd=folder, check=True)
    subprocess.run(["ld", "--build-id=none", "-T", "economy.ld", "dual.o", "-o", "dual.elf"],
                   cwd=folder, check=True)
    binary = ELFFile(BytesIO((folder/"dual.elf").read_bytes()))
    _, info = unwind._info(binary)
    frames = {i["initial_location"]: i for i in info.get_entries() if isinstance(i, FDE)}
    require(set(frames) == set(AT.values()), "extra helper FDE")
    products = {}
    bound = 0x3829680+1205
    for name, (_, pc, _, hit, miss) in SITES.items():
        gate = BRANCH[name]
        offset = AT[name]
        active = binary.get_section_by_name(".tail_"+name)
        extra = binary.get_section_by_name(".body_"+name)
        label, = binary.get_section_by_name(".symtab").get_symbol_by_name("relay_"+name)
        relay = label["st_value"]
        require(active["sh_addr"] == pc+9 and active.data_size == 16 and active["sh_flags"] == 6 and
                pc+18 <= relay <= pc+20 and extra["sh_addr"] == offset and extra["sh_flags"] == 6,
                "fragment layout")
        require(bound <= offset and offset+extra.data_size <= END, "overlapping or oversized helper",
                name,hex(bound),hex(offset),extra.data_size)
        bound = offset + extra.data_size
        frame = frames[offset]
        require(frame["address_range"] == extra.data_size and
                all(unwind._state(frame, p) == state[name] for p in range(offset, bound)), "incorrect CFI")
        branch = bytes([0x7e])+pack("b", relay-gate-2)
        require(raw[gate] == 0x7e and decode(branch, gate)[0].operands[0].imm == relay, "wrong gate target")
        products[name] = Patch(name, width, relay, {gate: branch, pc+9: active.data()}, extra.data())
    return products


def manifest(parts):
    return {k: dict(width=p.width, start=hex(p.start), stop=hex(p.stop), size=len(p.body),
                    sha256=build.digest(p.body), relay=hex(p.relay),
                    changes={hex(a): build.digest(b) for a, b in p.changes.items()}) for k, p in parts.items()}


def extra_asm(folder, parts):
    """Only a local harness gets these two sections. No modified game image is created."""
    prefix = AT["econ_category"] & -4096
    emit = ['.section .dual,"ax",@progbits']
    for name, piece in parts.items():
        segment = folder/("economy-"+name+".bin")
        segment.write_bytes(piece.body)
        emit.extend([f".org {piece.start-prefix},0xcc", f'.incbin "{segment.name}"'])
    return "\n".join(emit)+"\n"


def verify_fixture(path, parts, raw, *, signal=False):
    binary = path.read_bytes()
    elf = ELFFile(BytesIO(binary))
    for name, patch in parts.items():
        h = patch.head
        start = h if signal else BRANCH[name]
        cut = h+25
        target = (raw[h:h+9]+patch.changes[h+9]) if signal else patch.projection(raw, start, cut)
        for at, expected in ((start, target), (patch.start, patch.body)):
            offset, = elf.address_offsets(at, len(expected))
            require(binary[offset:offset+len(expected)] == expected and
                    any(s["p_type"]=="PT_LOAD" and s["p_flags"]==5 and
                        s["p_vaddr"] <= at and at+len(expected) <= s["p_vaddr"]+s["p_filesz"]
                        for s in elf.iter_segments()), "different fixture code or permission", name)
    return build.digest(binary)
