"""Verify all five coordinate roots, including the two untouched Motion sites."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
from math import isqrt
from pathlib import Path
import re
from struct import unpack_from
from tempfile import TemporaryDirectory

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from verification import blocks, motion_parent as caller, motion_replay as reader
from verification import mutation_refinement_roots as roots
from verification.register_machine import DIS, code_at
from verification.root_flow import START, END, require, take
from . import band_trig_check as inputs, motion_parent as native, trig_routes as domain
from .trig_routes import SITES


PROOF = Path(__file__).with_name("trig_routes_proof.json")
REFERENCE = PROOF.with_name("band_trig_proof.json")
INS = {r[1]: site for site, r in SITES.items()}
OUT = {r[-1]: site for site, r in SITES.items()}
GATE_D, GATE_E = 0x1c2b8e0, 0x1c2b914
MUL_D = 0x1c2b9e9
READONLY = {0x3af7618: 10000, 0x3af7758: domain.D_HALF, 0x3af7760: domain.D_PERIOD}
PARTS = ((GATE_D, GATE_E), (GATE_E, 0x1c2b970), (MUL_D, 0x1c2ba9e), (0x1c2bbb8, 0x1c2bbbe))


def inputs_d(raw):
    require(take(DIS, raw, 0x1c2b872, "cmp byte ptr [rax + 0x87], 0", f"je {GATE_E:#x}",
                 "lea rax, [rip + 0x1ecbd5a]", "mov rax, qword ptr [rax]", "mov qword ptr [r15], rax",
                 "mov rax, qword ptr [r13 + 0xb20]", "mov qword ptr [rbx], rax",
                 "lea rcx, [rip + 0x1ecbebb]", "mov rdx, qword ptr [rcx]", "cmp rax, rdx",
                 "jle 0x1c2b8be", "lea rsi, [rip + 0x1ecbeb4]", "nop dword ptr [rax]",
                 "sub rax, qword ptr [rsi]", "mov qword ptr [rbx], rax", "mov rdx, qword ptr [rcx]",
                 "cmp rax, rdx", "jg 0x1c2b8b0", "neg rdx", "cmp rax, rdx", f"jge {GATE_D:#x}",
                 "lea rdx, [rip + 0x1ecbe93]", "nop dword ptr [rax]", "add rax, qword ptr [rdx]",
                 "mov qword ptr [rbx], rax", "xor esi, esi", "sub rsi, qword ptr [rcx]",
                 "cmp rax, rsi", "jl 0x1c2b8d0") == GATE_D, "D normalization")
    require(0x1c2b89d + 0x1ecbebb == 0x3af7758 and
            0x1c2b8ac + 0x1ecbeb4 == 0x1c2b8cd + 0x1ecbe93 == 0x3af7760, "normalization address")
    require(take(DIS, raw, GATE_D, "mov rdi, rbx", f"call {inputs.SINE:#x}", "mov rbp, rax",
                 "mov rdi, rbx", f"call {inputs.COSINE:#x}", "mov rcx, rax", "mov rbx, rbp",
                 "neg rbx", f"jb {MUL_D:#x}", "test rcx, rcx", f"jne {MUL_D:#x}",
                 "xor edi, edi", "xor ebp, ebp", "jmp 0x1c2bf75") == GATE_E, "D reader pair")
    require(take(DIS, raw, MUL_D, "mov rax, rbp", "imul rax, rbp", "mov rdi, rcx",
                 "imul rdi, rcx", "add rdi, rax") == SITES["d"][1], "D input")


def inputs_e(raw):
    require(take(DIS, raw, GATE_E, "movups xmm0, xmmword ptr [r12 + 8]", "movaps xmmword ptr [rsp], xmm0",
                 "mov rbp, qword ptr [rsp]", "mov r8, qword ptr [rsp + 8]",
                 "mov r10, qword ptr [r13 + 0xab0]", "mov r9, qword ptr [r13 + 0xab8]",
                 "sub r10, rbp", "sub r9, r8", "mov qword ptr [rsp + 0x20], r10",
                 "mov qword ptr [rsp + 0x28], r9", "mov rax, r10", "imul rax, r10", "mov rdi, r9",
                 "imul rdi, r9", "add rdi, rax", "lea rax, [rip + 0x1ecbcbb]", "mov rcx, qword ptr [rax]",
                 "mov rax, rcx", "imul rax, rcx", "cmp rdi, rax",
                 f'jbe {SITES["e"][1]:#x}') == 0x1c2b970, "E input")
    require(0x1c2b95d + 0x1ecbcbb == 0x3af7618 and READONLY[0x3af7618]**2 == domain.LIMIT,
            "E threshold address")


def loops(raw):
    for label, after in (("d", SITES["e"][1]), ("e", SITES["d"][2])):
        _, entry, small, signed, loop, end = SITES[label]
        gap = take(DIS, raw, entry, "cmp rdi, 2", f"jb {small:#x}", "mov rdx, rdi", "shr rdx, 1",
                   f"jmp {loop:#x}")
        require(all(i.mnemonic == "nop" for i in code_at(raw, (gap, signed)).values()), "non-padding")
        require(take(DIS, raw, signed, "mov rax, rdi", "cqo", "idiv rsi", "add rax, rsi", "mov rdx, rax",
                     "shr rdx, 0x3f", "add rdx, rax", "sar rdx, 1", "cmp rdx, rsi",
                     f"jge {end:#x}") == loop, "signed step")
        require(take(DIS, raw, loop, "mov rsi, rdx", "mov rax, rdi", "or rax, rdx", "shr rax, 0x20",
                     f"jne {signed:#x}", "mov eax, edi", "xor edx, edx", "div esi",
                     f"jmp {signed+8:#x}") == after, "narrow step")
        require(take(DIS, raw, small, "mov rsi, rdi") == end, "small result")
        take(DIS, raw, end, "test rsi, rsi" if label == "d" else "cmp rsi, rcx")


def layout(raw):
    inputs_d(raw)
    inputs_e(raw)
    loops(raw)
    inputs.fold(raw, False)
    inputs.fold(raw, True)
    inputs.wave(raw)
    existing = inputs.entries(raw)
    elf = ELFFile(BytesIO(raw))
    for at, value in READONLY.items():
        pos = native.offset(elf, at, at+8, 4)
        require(unpack_from("<Q", raw, pos)[0] == value, "different constant")
    # The first instruction of the helper pair and of the point path can be
    # entered from normalization and the mode branch respectively.
    targets = {pc for a, b in PARTS for pc in range(a, b)}
    expected = {0x1c2b8c4: GATE_D, 0x1c2b879: GATE_E, 0x1c2b8fc: MUL_D, 0x1c2b905: MUL_D,
                0x1c2b96a: SITES["e"][1]}
    for label in ("d", "e"):
        _, entry, small, signed, loop, end = SITES[label]
        expected.update({entry+4: small, entry+16: loop, signed+27: end, loop+13: signed, loop+21: signed+8})
    code = code_at(raw, (START, END))
    jumps = {}
    for pc, op in code.items():
        if op.group(CS_GRP_JUMP) or op.group(CS_GRP_CALL):
            require(op.operands[0].type == X86_OP_IMM, "computed Motion branch")
            dst = op.operands[0].imm
            if dst in targets:
                jumps[pc] = dst
    require(jumps == expected, "unexpected local jump", jumps)
    near = {}
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not segment["p_flags"] & 1:
            continue
        text, base = segment.data(), segment["p_vaddr"]
        for marker in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", text):
            if marker.end()+4 <= len(text):
                target = base+marker.end()+4+unpack_from("<i", text, marker.end())[0]
                if target in targets:
                    near[base+marker.start()] = target
    require(near == {pc: dst for pc, dst in expected.items() if code[pc].size > 2},
            "other rel32 entry", near)
    symbols = [s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(targets.isdisjoint(symbols), "symbol inside helper entry")
    for section in (".rela.dyn", ".rela.plt"):
        for rel in elf.get_section_by_name(section).iter_relocations():
            addr, addend = rel["r_offset"], rel["r_addend"]
            require(all(not at-8 < addr < at+8 for at in READONLY), "relocated constant")
            require(targets.isdisjoint((addr, addend, symbols[rel["r_info_sym"]]+addend)), "relocation entry")
    return {"abc": existing, "de": {hex(pc): hex(dst) for pc, dst in jumps.items()},
            "near": len(near), "constants": {hex(k): v for k, v in READONLY.items()}}


class Five(reader.Replay):
    """Keep all old detailed observations and add D and E."""
    def _instruction(self, vm, address, size, data):
        pc = address-blocks.B
        if pc in INS:
            site = INS[pc]
            require(self.current is None, "overlapping sites")
            state = {k: vm.reg_read(v) for k, v in blocks.REG.items()}
            n = state[SITES[site][0]]
            self.snapshots.append((site, "before", reader.snapshot(vm)))
            if site == "d":
                require(n == (state["rbp"]**2 + state["rcx"]**2) & reader.MASK and n > 0, "D components")
            if site == "e":
                require(state["rax"] == domain.LIMIT and state["rcx"] == 10000 and
                        n == (state["r10"]**2 + state["r9"]**2) & reader.MASK and domain.e_allowed(n),
                        "E components or threshold")
            self.current = site, n, state
            self.divisions = [0, 0]
        if self.current:
            encoding = self.code[pc:pc+size]
            self.divisions[0] += encoding == b"\xf7\xf6"
            self.divisions[1] += encoding == b"\x48\xf7\xfe"
        if pc in OUT:
            site, n, before = self.current
            require(OUT[pc] == site, "mismatched root exit")
            after = {k: vm.reg_read(v) for k, v in blocks.REG.items()}
            r = isqrt(n)
            require(after["rsi"] == r, "wrong integer root")
            if site in ("d", "e"):
                expected = before | {"rsi": r, "rip": address}
                if n < 2:
                    flags = roots.compare_flags(n, 2)
                    require(sum(self.divisions) == 0, "unexpected trivial division")
                else:
                    total = r+n//r
                    expected.update(rax=total, rdx=total//2)
                    flags = roots.compare_flags(total//2, r)
                    require(sum(self.divisions) > 0, "missing original division")
                expected["eflags"] = (before["eflags"] & ~roots.STATUS) | flags
                require(after == expected, "different D/E boundary", site, n)
            self.snapshots.append((site, "after", reader.snapshot(vm)))
            self.events_five.append((site, n, *self.divisions))
            self.current = None
        super()._instruction(vm, address, size, data)

    def run(self, item, *, reference=False):
        self.current = None
        self.snapshots, self.events_five = [], []
        result = self.replay_one(item, check=not reference)
        require(self.current is None and len(self.snapshots) == 2*len(self.events_five), "unterminated root")
        return result


def controls(raw):
    """Additional regular inputs. No interleaved stores in this verifier."""
    old = Five(raw, detailed=True)
    d, e = [], []

    def observe(item):
        truth = old.run(item, reference=True)
        for field in ("angle", "factor"):
            if old.first.get(field) == "read" and item["input"][field] is None:
                item["input"][field] = 0
            elif old.first.get(field) == "write":
                item["input"][field] = None
        return item | {"output": truth["output"], "route": truth["route"]}

    for angle in (0, 1, -1, 77749, 314138, 314200, -314200, 314201, -314201, 628319, 628400,
                  -628319, -628400, 3*628400+314200):
        d.append(observe(domain.d_case(angle)))
        require([(k, n) for k, n, _, _ in old.events_five] == [("d", domain.d_argument(angle))],
                "D construction", angle)
    values = sorted(set(range(64)) | {9999**2, 10000**2} |
                    {(1 << k)+v for k in range(6, 27) for v in (-1, 0, 1)} |
                    set(range(domain.LIMIT-64, domain.LIMIT)))
    for n in values:
        if domain.e_allowed(n):
            e.append(observe(domain.e_case(n)))
            require(old.events_five[0][:2] == ("e", n), "E construction", n)
    for x, y in ((1 << 32, 0), (10000, 1)):
        e.append(observe(domain.xy_case(x, y)))
        require((old.events_five[0][:2] == ("e", 0)) if not y else
                all(v[0] != "e" for v in old.events_five), "E gate")
    return {"synthetic_d": d, "synthetic_e": e}


def visits(groups, images):
    engines = {key: Five(blob, detailed=True) for key, blob in images.items()}
    stock, trial = engines["stock"], engines["v25ra"]
    report = {}
    for label, cases in groups.items():
        paths = Counter()
        sequences = []
        events = 0
        costs = {k: {name: Counter() for name in SITES} for k in engines}
        for index, case in enumerate(cases):
            truth = stock.run(case)
            observed = trial.run(case)
            require(observed == truth and trial.snapshots == stock.snapshots and
                    trial.events == stock.events, "changed Motion events", label, index)
            path = "".join(row[0] for row in stock.events_five)
            paths[path] += 1
            seq = [(key, n) for key, n, _, _ in stock.events_five]
            require(seq == [(k, n) for k, n, _, _ in trial.events_five], "different trace")
            sequences.append((case["tick"], seq, truth["output"]))
            events += len(stock.events)
            for image, engine in engines.items():
                for site, n, narrow, wide in engine.events_five:
                    cost = costs[image][site]
                    cost["calls"] += 1
                    cost["narrow"] += narrow
                    cost["wide"] += wide
                    cost["zero"] += n == 0
                    cost["one"] += n == 1
                    cost["dividing"] += narrow+wide > 0
                    cost[f"high_{n>>32}"] += 1
        require(all(costs["stock"][site] == costs["v25ra"][site] for site in ("d", "e")),
                "unchanged divider paths")
        if label.startswith("tick"):
            require(paths.keys() <= {"ea", "bc"} and costs["stock"]["e"]["zero"] == paths["ea"],
                    "different observed route", label)
        report[label] = dict(calls=len(cases), visits=dict(paths), costs=costs, events=events,
                             observed=caller.fingerprint(sequences))
    return report


def verify(folder):
    images = {k: inputs.SOURCES[k].read_bytes() for k in ("stock", "v25ra")}
    identities = {k: native.sha(blob) for k, blob in images.items()}
    require(identities == {k: inputs.IMAGES[k] for k in images}, "different products")
    raw, new = images.values()
    entries = layout(raw)
    require(entries == layout(new) and all(raw[a:b] == new[a:b] for a, b in PARTS),
            "changed D or E")
    groups = domain.recorded(raw) | controls(raw)
    distribution = visits(groups, images)
    corpus = native.corpus(groups, 1)
    fixtures = {}
    rows = domain.common.layouts()["ra"]
    for name, data in images.items():
        extra = {} if name == "stock" else {r["start"]: r["size"] for r in rows.values()}
        record = native.compile_fixture(folder/name, inputs.SOURCES[name], extra)
        require(record["image_sha256"] == identities[name], "different native input", name)
        checks = native.run_one(folder/name/"motion", corpus)
        require(all(x["calls"] == len(groups[k]) and x["ns"] == 0 for k, x in checks.items()),
                "native call count")
        fixtures[name] = record["binary_sha256"]
    return dict(roots={k: [hex(x) if isinstance(x, int) else x for x in v] for k, v in SITES.items()},
                images=identities, layout=entries, groups=distribution, native=fixtures,
                inputs=native.sha(corpus.payload), outputs=native.sha(corpus.outputs),
                e_count=domain.e_count(), previous=native.sha_file(REFERENCE))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    folder = args.folder.resolve()
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        result = verify(Path(tmp).resolve())
    encoded = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different five-root receipt")
    else:
        with (folder/"proof.json").open("xb") as out:
            out.write(encoded)
    for label, row in result["groups"].items():
        print(label, row["visits"], row["costs"]["stock"]["d"], row["costs"]["stock"]["e"])
