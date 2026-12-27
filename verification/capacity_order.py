"""Link three ordered capacity lookups at their original compare and first-touch PCs."""
from dataclasses import dataclass
from io import BytesIO
from struct import pack
import subprocess
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, build
from .register_machine import DIS
from .root_flow import require, take

BASE = 0x5911000
SOURCE = build.PATCHES/"capacity_order.S"


@dataclass(frozen=True)
class Site:
    head:int
    hit:int
    miss:int
    relay:int
    dest:int
    base:str
    cur:str
    end:str
    key:int
    low:bytes


SITES = {
    "dd": Site(0x14e7ae0, 0x14e7b20, 0x14e7b5d, 0x14e7adb, BASE,
               "rcx", "rdx", "rax", 0xdd, bytes.fromhex("38d0")),
    "de": Site(0x14e7c60, 0x14e7ce0, 0x14e7c3c, 0x14e7cd2, BASE+512,
               "rsi", "rdx", "rcx", 0xde, bytes.fromhex("38d1")),
    "last": Site(0x14e7ef0, 0x14e7f08, 0x14e7f66, 0x14e7f61, BASE+1024,
                 "rsi", "rdi", "rdx", 0x179, bytes.fromhex("4038fa")),
}
ORIGIN, STOP = 0x14e7000, 0x14e8000
MISS_DE, JOIN_DE = 0x14e7c72, 0x14e7c74
WIDTHS = (8, 16)


def rel(pc, dst, op=0xeb):
    return bytes([op])+pack("<b", dst-pc-2)


def jump(pc, dst, op=b"\xe9"):
    return op+pack("<i", dst-pc-len(op)-4)


def assemble(folder, width):
    require(width in WIDTHS, "width")
    subprocess.run(["gcc", "-c", "-DWIDTH="+str(width), SOURCE.resolve(), "-o", "body.o"], cwd=folder, check=True)
    cmd = ["ld", "--build-id=none", "-o", "body", "-Ttext", hex(BASE), "-e", "scan_dd", "body.o"]
    for k, site in SITES.items():
        for label in ("head", "hit", "miss"):
            cmd.extend(["--defsym", f"{label}_{k}={getattr(site, label):#x}"])
    subprocess.run(cmd, cwd=folder, check=True)
    elf = ELFFile(BytesIO((folder/"body").read_bytes()))
    result = {}
    for k, site in SITES.items():
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("scan_"+k)
        n = sym["st_size"]
        require(0 < n <= 512 and sym["st_value"] == site.dest, "auxiliary range", k, n)
        off, = elf.address_offsets(site.dest, n)
        result[k] = elf.stream.getvalue()[off:off+n]
    return result


def changes(raw):
    require(build.digest(raw) == ORIGINAL, "27144646")
    changes = {}
    for k, s in SITES.items():
        h = s.head
        require(take(DIS, raw, h, f"cmp dword ptr [{s.base} + {s.cur}], {s.key:#x}", f"je {s.hit:#x}",
                     f"add {s.cur}, 4", f"cmp {s.end}, {s.cur}", f"jne {h:#x}") == h+18, "scalar", k)
        gate = h+13+len(s.low)
        payload = s.low+rel(gate, h, 0x7f)+rel(gate+2, s.relay)
        changes[h+13] = payload.ljust(7, b"\x90")
        changes[s.relay] = jump(s.relay, s.dest)
    # DD retains both source reads and both constants. The padding contains the relay.
    changes[0x14e7ad4] = rel(0x14e7ad4, 0x14e7ae0)+bytes.fromhex("0f1f440000")
    # DE has no trailing jump. Its original zeroing instruction is moved to
    # the padding before the fallback pointer. The stale-slot fallthrough skips it.
    changes[0x14e7c3a] = rel(0x14e7c3a, 0x14e7c40)+b"\x31\xed"+rel(0x14e7c3e, JOIN_DE)
    changes[0x14e7c4f] = rel(0x14e7c4f, 0x14e7c3c, 0x7e)
    changes[SITES["de"].relay] += bytes.fromhex("660f1f840000000000")
    # Use the common zero-amount return for a negative value. RDX is
    # cleared by the caller immediately after the join on every path.
    changes[0x14e7f2e] = rel(0x14e7f2e, 0x14e7f04, 0x78)
    changes[0x14e7f35] = bytes.fromhex("4839d0 480f43c2")+rel(0x14e7f3c, 0x14e7f66)+b"\x90"
    return changes


def page(raw, edits):
    result = bytearray(raw[ORIGIN:STOP])
    last = ORIGIN
    for a, data in sorted(edits.items()):
        require(last <= a < a+len(data) <= STOP, "overlapping site")
        last = a+len(data)
        result[a-ORIGIN:last-ORIGIN] = data
    return bytes(result)
