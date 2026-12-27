"""Native Motion fixtures with independent observation and two-load controls."""
from io import BytesIO
from pathlib import Path
from struct import pack
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from verification import motion_replay as reader
from verification.register_machine import DIS
from verification.root_flow import END, START, require, take
from . import motion_parent as native, trig_fourth as d, trig_wave as wave


DRIVER = Path(__file__).with_name("trig_fourth_capture.cpp").resolve()
ASM = DRIVER.with_suffix(".S")
STRIDE = reader.OUTPUT.size + 400 + 4096
READERS = (("sine", 0x3492320, 0x3492328), ("cosine", 0x3492460, 0x349246f))


def check_input(data):
    """Inside the parent fixture, Ra and D differ only in six bytes and the tail."""
    old, new = data["v25ra"], data["v27d"]
    require(old[START:d.SITE] == new[START:d.SITE] and old[d.LIMIT:END] == new[d.LIMIT:END] and
            take(DIS, new, d.SITE, f"jmp {d.HELPER:#x}", "nop") == d.LIMIT, "D entry")
    require(take(DIS, new, d.HELPER, f"movabs rax, {(1<<64)-d.LO:#x}", "add rax, rdi",
                 f"cmp rax, {d.STOP-d.LO:#x}", f"jae {d.routes.SITES['d'][4]:#x}") == d.HELPER+25 and
            take(DIS, new, d.END_HELPER-5, f"jmp {d.END_D:#x}") == d.END_HELPER, "D exits")
    spans = additions("R")
    require(all(old[a:a+n] == new[a:a+n] for a, n in spans.items()), "different A/B/C")
    for name, a, b, _ in native.SECTIONS:
        if name != "m_body":
            require(data["stock"][a:b] == old[a:b] == new[a:b], "changed support function", name)
    return dict(site=hex(d.SITE), entry=hex(d.HELPER), size=d.END_HELPER-d.HELPER,
                helper=native.sha(new[d.HELPER:d.END_HELPER]))


def additions(role):
    if role == "O":
        return {}
    spans = {r["start"]: r["size"] for r in d.angles.common.layouts()["ra"].values()}
    if role in ("D", "W"):
        spans[d.HELPER] = d.END_HELPER-d.HELPER
    return spans


def provider(program):
    """Add test-only input suppliers around the two MOV instructions in a copy of a tiny fixture."""
    body = program.read_bytes()
    require(len(body) < 1 << 20, "expected isolated executable")
    elf = ELFFile(BytesIO(body))
    edited = bytearray(body)
    for name, start, after in READERS:
        for action, pc, size in (("before", start, 5), ("after", after, 10)):
            sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(f"{name}_{action}")
            target = sym["st_value"]
            at = native.offset(elf, pc, pc+size, 5)
            ins = list(DIS.disasm(body[at:at+size], pc))
            expected = ("push rbx", "sub rsp, 0x10") if action == "before" else (
                f"movabs rdx, {d.math.PIECE:#x}",)
            require(tuple(i.mnemonic+" "+i.op_str for i in ins) == expected, "fixture control cuts")
            edited[at:at+size] = pack("<Bi", 0xe9, target-pc-5)+b"\x90"*(size-5)
        a = native.offset(elf, start+5, after, 5)
        require(edited[a:a+after-start-5] == body[a:a+after-start-5], "changed actual load")
    path = program.with_name("motion-pairs")
    with path.open("xb") as output:
        output.write(edited)
    path.chmod(0o500)
    return native.sha_file(path)


def fixtures(folder, fourth, block, *, capture=False):
    require(native.sha(block) == d.compat.proof.BLOCK, "different Wave code")
    paths = d.compat.sources(fourth)
    receipts = {}
    for role, image in d.IMAGES.items():
        path = folder/role/"motion"
        if role == "W":
            path.parent.mkdir(mode=0o700)
            changed, pos = wave.update_fixture(folder/"D/motion", path, block)
            record = dict(binary_sha256=native.sha(changed), offset=pos)
        else:
            record = native.compile_fixture(path.parent, paths[image], additions(role))
            require(record["image_sha256"] == d.compat.EXPECTED[image], "unexpected input")
        raw = path.read_bytes()
        elf = ELFFile(BytesIO(raw))
        start = native.offset(elf, wave.START, wave.STOP, 5)
        source = native.sha(raw[start:start+wave.STOP-wave.START])
        digest = native.sha(elf.get_section_by_name(".text").data())
        reference = receipts["O"]["runner"] if receipts else record["runner_sha256"]
        require(digest == reference, "different runner code")
        require(source == (d.compat.proof.BLOCK if role == "W" else d.compat.PRIOR), "different Wave cut")
        receipts[role] = dict(program=record["binary_sha256"], runner=digest)
        if capture:
            receipts[role]["staged"] = provider(path)
    return receipts


def capture_programs(folder, fourth, block):
    require(not any(c in str(ASM) for c in ('"', "\\", "\n")), "assembly path")
    with patch.object(native, "NATIVE", DRIVER), patch.object(
            native, "checked_call", return_value=[f'.include "{ASM}"']):
        return fixtures(folder, fourth, block, capture=True)


def stimulus(items):
    data = bytearray(pack("<Q", len(items)))
    for sample, values in items:
        data.extend(reader.INPUT.pack(*reader.decode(sample)))
        data.extend(reader.OUTPUT.pack(*reader.output_words(sample["output"])))
        require(len(values) in (0, 2, 4), "invalid synthetic values")
        data.extend(pack("<QQ4q", native.MXCSR, len(values), *values, *([0]*(4-len(values)))))
    return bytes(data)


def check_capture(folder, items, staged=False, control=None):
    data = stimulus(items)
    expected = None
    report = dict(calls=len(items), input=native.sha(data))
    for role in d.ROLES:
        program = folder/role/("motion-pairs" if staged else "motion")
        result = subprocess.run([program, "staged" if staged else "ordinary"], input=data,
                                stdout=subprocess.PIPE, check=True).stdout
        require(len(result) == len(items)*STRIDE, "incomplete native state", role)
        if expected is None:
            expected = result
        if result != expected:
            first = next(i for i, (x, y) in enumerate(zip(result, expected, strict=True)) if x != y)
            raise ValueError("native Motion result mismatch", role, *divmod(first, STRIDE))
    if control is not None:
        require(expected == control, "same input differs with control enabled")
    for label, start, end in (("output", 0, 80), ("registers", 80, 480), ("stack", 480, STRIDE)):
        report[label] = native.sha(b"".join(expected[i+start:i+end] for i in range(0, len(expected), STRIDE)))
    return report, expected


def native_observations(folder, fourth, block, inputs, staged):
    receipts = capture_programs(folder, fourth, block)
    ordinary = {}
    for key, items in inputs.items():
        report, result = check_capture(folder, [(i, ()) for i in items])
        ordinary[key] = report
        if key == "special_d":
            same = [(item, (d.routes.normalize_d(item["input"]["coeff"][3]),)*2) for item in items]
            control, _ = check_capture(folder, same, True, result)
    extra = {k: check_capture(folder, items, True)[0] for k, items in staged.items()}
    return dict(assembly=native.sha_file(ASM), source=native.sha_file(DRIVER), programs=receipts,
                ordinary=ordinary, identical_pair_control=control, staged=extra, stride=STRIDE)
