"""Construct independent register states for Linux signal-frame tests."""
from bisect import bisect_right
from dataclasses import dataclass
import io
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from patcher import build, unwind


REGISTERS = {3:"rbx", 6:"rbp", 12:"r12", 13:"r13", 14:"r14", 15:"r15"}


@dataclass(frozen=True)
class Range:
    name: str
    first: int
    last: int  # exclusive
    pushes: tuple
    padding: int = 0
    popped: int = 0

    def stub(self, corrupt=0):
        # All stack operations are outside the sampled ranges. Position
        # the first one-byte trap just before the first desired PC.
        name = self.name
        rows = ['.section .prepare,"ax",@progbits',f".globl probe_{name}",f"probe_{name}:"]
        for reg in self.pushes:
            rows += [f"push %{reg}",f"xor %{reg},%{reg}"]
        if self.padding:
            rows.append(f"sub ${self.padding},%rsp")
        restore = [f"pop %{reg}" for reg in reversed(self.pushes)]
        rows += restore[:self.popped]
        if corrupt:
            if not 1<=corrupt<=self.popped:
                raise ValueError("fault must target a popped register")
            rows.append(f"movq $0, -{8*corrupt}(%rsp)")
        rows += [f"jmp .Lstart_{name}",f".Lend_{name}:"]
        if self.padding:
            rows.append(f"add ${self.padding},%rsp")
        rows += restore[self.popped:]
        rows += ["mov $1,%eax","ret",f'.section .probe_{name},"ax",@progbits',
                 f".Lstart_{name}:",f".rept {self.last-self.first}","int3",".endr",
                 f"jmp .Lend_{name}"]
        return "\n".join(rows)


def leaf(dis, image, start, length):
    # Unlike the jump redirects, this C++ leaf has its own prologue.
    # Model the pushes and pops from executable instructions. At 1eb we
    # enter from the earlier conditional jump, with both registers saved.
    code = {i.address-start:(i.mnemonic,i.op_str)
            for i in dis.disasm(image[start:start+length],start)}
    expected = {
        9:("je",f"{start+0x272:#x}"), 15:("push","rbp"), 19:("push","rbx"),
        23:("ja",f"{start+0x1eb:#x}"), 0x1e8:("pop","rbx"),
        0x1e9:("pop","rbp"), 0x1ea:("ret",""), 0x274:("ret",""),
    }
    if length!=0x275 or any(code.get(pc)!=op for pc,op in expected.items()):
        raise ValueError("unrecognized name-search leaf")
    both = ("rbp","rbx")
    for a,b,stack,popped in (
        (0,16,(),0), (16,20,("rbp",),0), (20,0x1e9,both,0),
        (0x1e9,0x1ea,both,1), (0x1ea,0x1eb,both,2),
        (0x1eb,0x272,both,0), (0x272,length,(),0),
    ):
        yield Range(f"leaf_{a:x}",start+a,start+b,stack,popped=popped)


def ranges(raw, image, *, ordered=False, current=False, serial=False, selected=None, fixed=()):
    original,release = (ELFFile(io.BytesIO(blob)) for blob in (raw,image))
    old = unwind.index(original)
    pending = dict(unwind.index(release)[len(old):])
    addr,info = unwind._info(original)
    section = release.get_section_by_name(".eh_frame.sre")
    dis = Cs(CS_ARCH_X86,CS_MODE_64)
    dis.detail = True
    sites = (build.SITES | build.SERIAL_SCANS) if serial else build.SITES
    for name,(_,pc,end,*_) in sites.items():
        if selected is not None and name not in selected:
            # The caller has independently checked the fixed intervals.
            # They reuse the native FDE and have no additional frame.
            if name != "rarity" and name not in fixed and raw[pc:end] != image[pc:end]:
                raise ValueError("unexpected edit outside probe set", name)
            continue
        if (ordered and name in ("mark_merge","mark_scale")) or (current and name=="update_hint"):
            if image[pc:end] != raw[pc:end]:
                raise ValueError("modified native site",name)
            continue
        if name=="extract":
            continue
        op = "call" if name=="rarity" else "jmp"
        branch = next(i for i in dis.disasm(image[pc:end],pc) if i.mnemonic==op)
        start = branch.operands[0].imm
        frame = pending.pop(start)-section["sh_addr"]
        length, = struct.unpack_from("<I",section.data(),frame+12)
        # A fast block may fill the whole 8 KiB page (v11's guarded copy
        # is larger than the older 1 KiB sanity bound).
        if not 0<length<=8192:
            raise ValueError("invalid code range")
        if name=="rarity":
            yield from leaf(dis,image,start,length)
            continue
        # Take register locations exclusively from the original at the
        # redirect, never the new frame being tested.
        _,slot = old[bisect_right(old,(pc,1<<40))-1]
        depth,slots = unwind._state(info._parse_entry_at(slot-addr),pc)
        saved = sorted(slots,key=slots.get,reverse=True)
        if saved[0]!=16 or any(slots[r]!=-8*(n+1) for n,r in enumerate(saved)):
            raise ValueError("noncontiguous frame",name)
        padding = depth - 8*len(saved)
        if not 0<=padding<=4096 or padding%8:
            raise ValueError("frame padding",name)
        yield Range(name,start,start+length,tuple(REGISTERS[r] for r in saved[1:]),padding)
    if pending:
        raise ValueError("missing probe",pending)


def batches(raw, image, *, ordered=False, current=False, serial=False, selected=None, fixed=()):
    # A jump back to the restoring epilogue needs five bytes. Closely
    # spaced probes use separate libraries to avoid overlapping code.
    groups = []
    probes = ranges(raw, image, ordered=ordered, current=current, serial=serial, selected=selected, fixed=fixed)
    for row in sorted(probes,key=lambda item:item.first):
        for group in groups:
            if group[-1].last+5<=row.first:
                group.append(row)
                break
        else:
            groups.append([row])
    if selected is not None and {r.name for g in groups for r in g} != set(selected):
        raise ValueError("incomplete selected frames")
    expected = (len(selected) if selected is not None else
                37+len(build.SERIAL_SCANS) if serial else 37 if current else 38 if ordered else 40)
    if sum(map(len,groups)) != expected:
        raise ValueError("unexpected number of redirects and leaf ranges")
    return groups
