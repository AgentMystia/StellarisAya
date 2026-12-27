"""Check the Wave interval against existing read-only images and their actual FDEs."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
import re
from struct import unpack_from
from tempfile import TemporaryDirectory

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import build, composed, unwind
from verification import inplace_closure, native_samples, piecewise_native
from verification.register_machine import DIS
from verification.root_flow import END, START, require, take
from . import trig_proof as proof, trig_wave as w, trig_wave_check as previous


PILOT = w.angles.common.BUILD/"aya-equivalence/d-pilot/stellaris"
ROLES = ("stock", "v25ra", "v27d")
SOURCES = {k: w.angles.SOURCES[k] for k in ROLES[:2]} | {"v27d": PILOT}
EXPECTED = {k: w.angles.IMAGES[k] for k in ROLES[:2]} | {
    "v27d": "643b918fc97b73d343f55f5120f2f8a11c2f002ac78b43b068c9403b91232b7c"}
PRIOR = "d168c2674dee36af3cb4ba38e5c61895adb515ef294894bb8eaceb5293989ff9"
PROOF = previous.PROOF.with_name("trig_compatibility_proof.json")
CALLS = (0x349239a, 0x349243a, 0x34924de, 0x349257e, 0x3492624, 0x34926a5)


def sources(fourth=PILOT):
    return SOURCES | {"v27d": fourth}


def images(fourth=PILOT):
    data = {k: path.read_bytes() for k, path in sources(fourth).items()}
    require({k: w.sha(raw) for k, raw in data.items()} == EXPECTED, "unknown baseline")
    return data


def callers(raw, elf):
    """Count even accidental near CALL/JMP encodings anywhere in executable segments."""
    found = []
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not segment["p_flags"] & 1:
            continue
        text, start = segment.data(), segment["p_vaddr"]
        for match in re.finditer(rb"[\xe8\xe9]", text):
            end = match.end()+4
            if end <= len(text) and start+end+unpack_from("<i", text, match.end())[0] == w.ENTRY:
                found.append(start+match.start())
    require(tuple(found) == CALLS, "different helper caller")
    for pc in found:
        require(take(DIS, raw, pc, f"call {w.ENTRY:#x}") == pc+5, "call displacement")
    # Two folds have twins precisely 0xa0 bytes later. Only the displacement changes.
    for name, pc in (("sine_word", CALLS[0]), ("cosine_word", CALLS[2])):
        a, b = w.angles.HELPERS[name]
        require(raw[a:pc+1] == raw[a+160:pc+161] and raw[pc+5:b] == raw[pc+165:b+160],
                "different twin", name)
    # The remaining caller generates two separate addresses in its own stack frame.
    for pc, call in ((0x34925fe, CALLS[4]), (0x349267f, CALLS[5])):
        require(take(DIS, raw, pc, "mov qword ptr [rsp + 0x10], rax", "cmp rax, 0x26598",
                     f"ja {call-18:#x}", "lea rdi, [rsp + 0x10]", f"jmp {call:#x}", "mov ecx, 0x4cb30",
                     "sub rcx, rax", "mov qword ptr [rsp + 8], rcx", "lea rdi, [rsp + 8]") == call,
                "changed call argument")
    return [hex(pc) for pc in found]


def overlay(local, protected):
    """Decode a 610-byte function. Include rel32 encodings straddling either cut."""
    code = {i.address: i for i in DIS.disasm(local, w.ENTRY)}
    require(len(local) == w.END-w.ENTRY == sum(i.size for i in code.values())
            and {w.START, w.STOP, proof.POP} <= set(code), "misaligned helper cut")
    edges = {}
    for pc, op in code.items():
        require(not op.group(CS_GRP_CALL), "new call")
        if op.group(CS_GRP_JUMP):
            operand = op.operands[0]
            require(operand.type == X86_OP_IMM and operand.imm in code and operand.imm >= w.STOP,
                    "misaligned or external edge", hex(pc))
            if w.START <= pc < w.STOP:
                edges[pc] = operand.imm
    require(list(edges.values()) == [w.SECOND, w.FOURTH, w.EXIT], "different Wave exit")
    require(all(b <= w.ENTRY or w.END <= a for a, b in protected), "helper overlap")
    patterns = {}
    for match in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", local):
        at, after = w.ENTRY+match.start(), w.ENTRY+match.end()+4
        if at >= w.STOP or after <= w.START:
            continue
        dst = after+unpack_from("<i", local, match.end())[0]
        require(not any(a <= dst < b for a, b in protected) and not w.ENTRY <= dst < w.STOP,
                "overlapping rel32 target", hex(at), hex(dst))
        patterns[at] = dst
    require(edges.items() <= patterns.items(), "unscanned branch")
    return dict(instructions=len(code), direct={hex(a): hex(b) for a, b in edges.items()},
                embedded={hex(a): hex(b) for a, b in patterns.items() if a not in edges})


def unwind_checks(folder, elf, image):
    index = unwind.index(elf)
    base, parser = unwind._info(elf)
    at = dict(index)[w.ENTRY]
    frame = parser._parse_entry_at(at-base)
    row = native_samples.Range("shared", w.ENTRY+3, proof.POP+1, ("r14", "rbx"))
    require(take(DIS, image, w.ENTRY, "push r14", "push rbx") == row.first and
            take(DIS, image, proof.POP, "pop rbx", "pop r14", "ret") == w.END and
            all(unwind._state(frame, pc) == (24, {16: -8, 3: -24, 14: -16})
                for pc in range(row.first, row.last)), "helper unwind rules")
    layout = dict(new_frames=len(index), roots=dict(shared=dict(size=row.last-row.first)))
    checked = piecewise_native.sample_frames(folder, image, layout, [[row]], 141626+(len(index)-147531),
                                             shared=True)
    require(checked["signal_positions"] == 604, "incomplete unwind samples")
    return dict(fde=hex(at), cfa=24, slots=dict(ra=-8, r14=-16, rbx=-24), **checked)


def verify(folder, fourth=PILOT):
    archived = json.loads(previous.PROOF.read_bytes())
    block = w.assemble(folder)
    require(proof.BLOCK == w.sha(block) == archived["block"] and
            w.sha_file(w.SOURCE) == archived["source"] and proof.arithmetic() == archived["arithmetic"] and
            proof.symbolic(block) == archived["symbolic"], "prior Wave arithmetic")
    sites = inplace_closure.guarded(composed.sites("v24e"))
    protected = [(a, b) for _, a, b, *_ in sites.values()] + [(START, END), (build.RX_END, build.LIMIT)]
    results = {}
    for role, raw in images(fourth).items():
        elf = ELFFile(BytesIO(raw))
        prior, local = raw[w.ENTRY:w.END], raw[w.ENTRY:w.START]+block+raw[w.STOP:w.END]
        require(w.ENTRY >> 12 == (w.END-1) >> 12 and w.offset(elf, w.ENTRY, w.END, 5) == w.ENTRY and
                w.sha(raw[w.START:w.STOP]) == PRIOR and w.sha(prior) == archived["paired"]["stock"] and
                w.sha(local) == archived["paired"]["trial"], "different helper or mapping")
        maps = proof.projection(raw, block)
        if role in previous.LABELS:
            require(maps == archived["maps"][role], "changed source projection")
        results[role] = dict(callers=callers(raw, elf), overlay=overlay(local, protected),
                             unwind=unwind_checks(folder/role, elf, raw), projection=maps)
    return dict(images=EXPECTED, previous=w.sha_file(previous.PROOF), prior=PRIOR, block=w.sha(block),
                functions={k: archived["paired"][k] for k in ("stock", "trial")}, results=results)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--fourth", type=Path, default=PILOT)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    root = args.folder.resolve()
    root.mkdir(parents=True, mode=0o700)
    with TemporaryDirectory(dir=root) as work:
        result = verify(Path(work), args.fourth)
    encoded = (json.dumps(result, indent=1, sort_keys=True)+"\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different combination checks")
    else:
        with (root/"proof.json").open("xb") as out:
            out.write(encoded)
    for label, item in result["results"].items():
        print(label, item["unwind"], item["overlay"])
