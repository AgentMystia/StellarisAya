"""Native complete Motion calls. Build and comparison are separate from clocks."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
from statistics import median

from elftools.elf.elffile import ELFFile

from verification import motion_parent as proof
from verification import motion_replay as replay


NATIVE = Path(__file__).with_suffix(".cpp")
PLAN = Path(__file__).with_name("motion_parent_plan.zh-CN.md")
SECTIONS = (
    ("m_access", 0x9d7b80, 0x9d7b88, "ax"),
    ("m_point", 0x13bc890, 0x13bc904, "ax"),
    ("m_system", 0x13bd080, 0x13bd0bb, "ax"),
    ("m_body", 0x1c2b5d0, 0x1c2d38c, "ax"),
    ("m_trig", 0x3492000, 0x3493000, "ax"),
    ("m_const", 0x3af7000, 0x3af8000, "a"),
)
GLOBALS = {"motion_enabled": 0x4ac1937, "motion_database": 0x4ac2270,
           "motion_invalid": 0x4ac2278, "motion_period": 0x4b0eff8}
HEADER = struct.Struct("<4Q")
GROUP = struct.Struct("<3Q")
WORD = struct.Struct("<Q")
SUMMARY = struct.Struct("<4Q")
VARIANTS = ("stock", "v9", "rd", "ra")
ORDER = ("OVAD", "VDOA", "DAVO", "AODV")
LABELS = dict(zip("OVDA", VARIANTS))
MXCSR = 0x1f80


def sha(value):
    return hashlib.sha256(value).hexdigest()


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def offset(elf, rva, end, flags):
    matches = []
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_flags"] == flags:
            base = seg["p_vaddr"]
            if base <= rva < end <= base + seg["p_filesz"]:
                matches.append(seg["p_offset"] + rva - base)
    if len(matches) != 1:
        raise ValueError(f"address {rva:#x} has {len(matches)} mappings with flags {flags}")
    return matches[0]


def checked_call():
    saved = ("rbx", "rbp", "r12", "r13", "r14", "r15")
    sentinel = {name: 0x12340000 + i for i, name in enumerate(saved)}
    return [".text", ".global motion_checked", ".type motion_checked,@function", "motion_checked:",
            *(f"pushq %{name}" for name in saved),
            "subq $8, %rsp", "movq %rsp,(%rsp)",
            *(f"movq ${sentinel[name]},%{name}" for name in saved),
            "call motion_parent", "cmpq %rsp,(%rsp)", "jne .Lbad",
            *(f"cmpq ${sentinel[name]},%{name}\njne .Lbad" for name in saved),
            "addq $8, %rsp", *(f"popq %{name}" for name in reversed(saved)),
            "ret", ".Lbad: ud2", ".size motion_checked,.-motion_checked",
            '.section .note.GNU-stack,"",@progbits']


def compile_fixture(dest, path, additions):
    """Extract local input bytes at their source addresses. No relinking of calls."""
    path = path.resolve()
    if any(c in str(path) for c in ('"', "\\", "\n")):
        raise ValueError("assembly path must be representable verbatim")
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    addresses = {}
    asm = []
    spans = []

    def section(name, addr, attrs):
        asm.append(f'.section .{name},"{attrs}",@progbits')
        addresses[name] = addr

    def include(start, end, flags):
        pos = offset(elf, start, end, flags)
        spans.append((start, end, pos, flags))
        asm.append(f'.incbin "{path}",{pos},{end-start}')

    for name, start, stop, attrs in SECTIONS:
        section(name, start, attrs)
        if name == "m_body":
            include(start, 0x1c2b850, 5)
            asm.extend((".global motion_parent", "motion_parent:"))
            include(0x1c2b850, stop, 5)
        else:
            include(start, stop, 5 if "x" in attrs else 4)
        if name == "m_point":
            asm.append("ud2")  # Unmodelled height lookup must fail closed.
    if additions:
        base = min(additions) & ~4095
        section("m_seed", base, "ax")
        for start, size in sorted(additions.items()):
            asm.append(f".org {start - base}")
            include(start, start + size, 5)
    for name, base, limit in (("m_state", 0x4ac1000, 0x4ac3000), ("m_clock", 0x4b0e000, 0x4b0f000)):
        section(name, base, "aw")
        for sym, addr in GLOBALS.items():
            if base <= addr < limit:
                asm.extend((f".org {addr - base}", f".global {sym}", f"{sym}:",
                            ".byte 0" if sym == "motion_enabled" else ".quad 0"))
    asm.extend(checked_call())
    dest.mkdir(parents=True, exist_ok=False)
    source = dest / "fixture.S"
    source.write_text("\n".join(asm) + "\n")
    binary = dest / "motion"
    subprocess.run(["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-fno-pie", "-no-pie", "-Wl,--build-id=none",
                    *(f"-Wl,--section-start=.{k}={v:#x}" for k, v in addresses.items()),
                    str(NATIVE), str(source), "-o", str(binary)], check=True)
    built = binary.read_bytes()
    check = ELFFile(BytesIO(built))
    symbols = check.get_section_by_name(".symtab")
    for name, addr in {**GLOBALS, "motion_parent": 0x1c2b850}.items():
        found, = symbols.get_symbol_by_name(name)
        if found["st_value"] != addr:
            raise AssertionError(name)
    for name, addr in GLOBALS.items():
        size = 1 if name == "motion_enabled" else 8
        pos = offset(check, addr, addr + size, 6)
        if built[pos:pos + size] != bytes(size):
            raise AssertionError(name)
    for start, end, pos, flags in spans:
        other = offset(check, start, end, flags)
        if built[other:other + end - start] != raw[pos:pos + end - start]:
            raise AssertionError(f"fixture byte or permission mismatch at {start:#x}")
    return {"image_sha256": sha(raw), "runner_sha256": sha(check.get_section_by_name(".text").data()),
            "binary_sha256": sha(built), "spans": [[start, end, flags] for start, end, _, flags in spans]}


@dataclass(frozen=True)
class Corpus:
    payload: bytes
    outputs: bytes
    summaries: tuple
    verify_summaries: tuple
    names: tuple

    def ordered(self, order_index):
        return self.payload[:24] + WORD.pack(order_index) + self.payload[32:]

    def check(self, data, order_index, measured):
        if not measured:
            if not data.startswith(self.outputs):
                raise AssertionError("native per-call output mismatch")
            data = data[len(self.outputs):]
        if len(data) != len(self.summaries) * SUMMARY.size:
            raise AssertionError("native group count mismatch")
        result = {}
        for turn, (group, calls, check, ns) in enumerate(SUMMARY.iter_unpack(data)):
            expected = (order_index // 2 * 3 +
                        (len(self.names) - 1 - turn if order_index % 2 else turn)) % len(self.names)
            expected_results = self.summaries if measured else self.verify_summaries
            if (group != expected or (calls, check) != expected_results[group] or
                    bool(ns) != measured or self.names[group] in result):
                raise AssertionError(f"native summary mismatch at group {turn}")
            result[self.names[group]] = {"calls": calls, "check": check, "ns": ns, "turn": turn}
        return result


def corpus(groups, target):
    if not groups or target < 1:
        raise ValueError("empty plan")
    rows = bytearray()
    outputs = bytearray()
    plan = bytearray()
    summaries = []
    verify_summaries = []
    row_count = 0
    for name, items in groups.items():
        if not items:
            raise ValueError(f"empty group {name}")
        repeats = (target + len(items) - 1) // len(items)
        plan.extend(GROUP.pack(row_count, len(items), repeats))
        check = 0
        for item in items:
            out = replay.output_words(item["output"])
            expected = replay.OUTPUT.pack(*out)
            rows.extend(replay.INPUT.pack(*replay.decode(item)))
            rows.extend(expected)
            rows.extend(WORD.pack(MXCSR))
            outputs.extend(expected)
            token = 0
            for word in out:
                token = (token * 131 + word) & replay.MASK
            check += token
        row_count += len(items)
        summaries.append((len(items) * repeats, check & replay.MASK))
        verify_summaries.append((len(items), check & replay.MASK))
    return Corpus(HEADER.pack(27144646, row_count, len(groups), 0) + rows + plan,
                  bytes(outputs), tuple(summaries), tuple(verify_summaries), tuple(groups))


def run_one(binary, data, order_index=0, measured=False):
    command = [str(binary), "measure" if measured else "verify"]
    raw = subprocess.run(command, input=data.ordered(order_index), stdout=subprocess.PIPE, check=True)
    return data.check(raw.stdout, order_index, measured)


def schedule():
    """Four balanced sequences and their mirrors. Every directed edge twice."""
    orders = (*ORDER, *(x[::-1] for x in ORDER[::-1]))
    if any(Counter(row[i] for row in orders) != Counter(dict.fromkeys(LABELS, 2)) for i in range(4)):
        raise AssertionError("unbalanced positions")
    edges = Counter((a, b) for row in orders for a, b in zip(row, row[1:]))
    if edges != Counter({(a, b): 2 for a in LABELS for b in LABELS if a != b}):
        raise AssertionError("unbalanced transitions")
    return [[LABELS[c] for c in row] for row in orders]


def make_groups(calls, prefix):
    result = {prefix + "_all": calls}
    for k in ("a", "bc", "other"):
        select = [row for row in calls if row["route"] == k]
        if select:
            result[prefix + "_" + k] = select
    return result


def unpack(payload, names):
    magic, n, k, turn = HEADER.unpack_from(payload)
    if (magic != 27144646 or k != len(names) or turn or not 1 <= n <= 65536 or
            not 1 <= k <= 512 or len(payload) != HEADER.size + n * 288 + k * GROUP.size):
        raise ValueError("invalid native replay plan")
    start = HEADER.size
    outputs = bytearray()
    tokens = []
    for _ in range(n):
        pos = start + replay.INPUT.size
        token = 0
        for word in replay.OUTPUT.unpack_from(payload, pos):
            token = (token * 131 + word) & replay.MASK
        tokens.append(token)
        outputs.extend(payload[pos:pos + replay.OUTPUT.size])
        start += 288
    summaries = []
    verify_summaries = []
    cursor = 0
    for at, count, repeats in GROUP.iter_unpack(payload[start:]):
        if at != cursor or not count or not repeats or cursor + count > n:
            raise ValueError("noncontiguous group")
        cursor += count
        check = sum(tokens[at:cursor]) & replay.MASK
        summaries.append((count * repeats, check))
        verify_summaries.append((count, check))
    if cursor != n:
        raise ValueError("unreferenced input")
    return Corpus(payload, bytes(outputs), tuple(summaries), tuple(verify_summaries), tuple(names))


def registered_sources():
    from benchmarks import signed_all as signed
    from verification.piecewise_native import extra

    root = (Path(__file__).resolve().parents[2] / "build/aya-mutation-proof/motion")
    sources = signed.width_sources(root)
    additions = {}
    for k, path in sources.items():
        image = path.read_bytes()
        if sha(image) != signed.WIDTH_IMAGES[k]:
            raise AssertionError(f"unexpected {k} source")
        details = {}
        if k in ("rd", "ra"):
            proof_file = signed.parent.PROOF if k == "rd" else signed.PROOF
            record = json.loads(proof_file.read_bytes())
            if record["candidate"] != signed.WIDTH_IMAGES[k]:
                raise AssertionError("wrong proof")
            details = record["layout"]["roots"]
        additions[k] = extra(image, k, details)
    return sources, additions


def write_new(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")


def check_compact(spans, before):
    from patcher.packed_roots import RA
    product = Path(__file__).resolve().parents[2] / "build/static-recompile/candidates/v25ra/stellaris"
    after = product.read_bytes()
    if sha(after) != RA.product:
        raise ValueError("unexpected compact Ra product")
    old, new = ELFFile(BytesIO(before)), ELFFile(BytesIO(after))
    checked = 0
    for start, end, flags in spans:
        a = offset(old, start, end, flags)
        b = offset(new, start, end, flags)
        if before[a:a+end-start] != after[b:b+end-start]:
            raise AssertionError(f"compact Ra mismatch at {start:#x}")
        checked += end - start
    return {"image_sha256": RA.product, "same_bytes_at_same_addresses": checked}


def real_groups(images, captured, roots):
    windows = proof.captured_windows(captured, roots)
    groups = {}
    checks = []
    for (info, items), (label, actual) in windows:
        if info["first"] != label["first"] or any(r["overlap"] for r in items):
            raise ValueError("wrong window or overlapping arguments")
        if not items:
            raise ValueError("empty window")
        evidence, observed = proof.validate(images, items)
        result = proof.check_stream(observed, actual, True)
        result["agrees"] = bool(result["matched_prefix"] and
                               (result["status"] == "equal" or
                                (info["capped"] and result["status"] == "observed_prefix") or
                                (label["capped"] and result["status"] == "captured_prefix")))
        checks.append({"call_window": info, "root_window": label,
                       "proof": evidence, "separate_root_capture": result})
        groups.update(make_groups(items, f'tick{info["first"]}'))
    return groups, {"calls_sha256": sha_file(captured), "roots_sha256": sha_file(roots),
                    "windows": checks}


def prepare(dest, sources, additions, target, captured=None, roots=None):
    if set(sources) != set(VARIANTS):
        raise ValueError("expected the four pre-registered images")
    dest.mkdir(parents=True, exist_ok=False)
    images = {k: sources[k].read_bytes() for k in VARIANTS}
    if captured is None:
        prefix = "legacy"
        items = proof.legacy(images["stock"], count=512, seed=9281)
        evidence, _ = proof.validate(images, items)
        evidence["damage"] = {k: proof.damage(images[k], items) for k in VARIANTS}
        groups = make_groups(items, prefix)
    else:
        prefix = "captured"
        groups, evidence = real_groups(images, captured, roots)
        if not all(w["separate_root_capture"]["agrees"] for w in evidence["windows"]):
            write_new(dest / "disagreement.json", evidence)
            raise AssertionError("separate root captures differ")
    data = corpus(groups, target)
    if unpack(data.payload, data.names) != data:
        raise AssertionError("binary manifest round-trip")
    (dest / "corpus.bin").write_bytes(data.payload)
    fixtures = {}
    for name in VARIANTS:
        fixture = compile_fixture(dest / name, sources[name], additions[name])
        if sha(images[name]) != fixture["image_sha256"]:
            raise AssertionError("source changed between interpreter and native fixture")
        fixtures[name] = fixture
        for i in range(len(schedule())):
            run_one(dest / name / "motion", data, i)
    if len({row["runner_sha256"] for row in fixtures.values()}) != 1:
        raise AssertionError("runner code changed across arms")
    evidence["compact_ra"] = check_compact(fixtures["ra"]["spans"], images["ra"])
    manifest = {"cohort": prefix, "groups": list(data.names), "calls_per_group": target,
                "plan_sha256": sha_file(PLAN),
                "input_counts": {k: len(v) for k, v in groups.items()},
                "payload_sha256": sha(data.payload), "outputs_sha256": sha(data.outputs),
                "summary": [list(x) for x in data.summaries], "proof": evidence,
                "fixtures": fixtures, "native_source_sha256": sha_file(NATIVE), "order": schedule()}
    write_new(dest / "manifest.json", manifest)
    return manifest


def measure(dest, cpu):
    manifest = json.loads((dest / "manifest.json").read_text())
    if (manifest["order"] != schedule() or manifest["native_source_sha256"] != sha_file(NATIVE)
            or manifest["plan_sha256"] != sha_file(PLAN)):
        raise AssertionError("preregistered schedule or runner changed")
    data = unpack((dest / "corpus.bin").read_bytes(), manifest["groups"])
    if (sha(data.payload) != manifest["payload_sha256"] or sha(data.outputs) != manifest["outputs_sha256"]
            or [list(x) for x in data.summaries] != manifest["summary"]):
        raise AssertionError("corpus or checks changed")
    for k, row in manifest["fixtures"].items():
        if sha_file(dest / k / "motion") != row["binary_sha256"]:
            raise AssertionError("fixture changed")
    os.sched_setaffinity(0, {cpu})
    write_new(dest / "started.json", {"manifest_sha256": sha_file(dest / "manifest.json"), "cpu": cpu})
    with (dest / "raw.jsonl").open("x") as f:
        for i, order in enumerate(schedule()):
            for j, name in enumerate(order):
                result = run_one(dest / name / "motion", data, i, measured=True)
                f.write(json.dumps({"pair": i, "position": j, "variant": name,
                                    "groups": result}, sort_keys=True) + "\n")
                f.flush()


def summarize(manifest, raw):
    order = schedule()
    if manifest["order"] != order or len(raw) != len(VARIANTS) * len(order):
        raise AssertionError("incomplete process series")
    names = manifest["groups"]
    table = {g: {k: [] for k in VARIANTS} for g in names}
    for index, record in enumerate(raw):
        pair, pos = divmod(index, len(VARIANTS))
        key = order[pair][pos]
        if ((pair, pos, key) != (record["pair"], record["position"], record["variant"])
                or set(record["groups"]) != set(names)):
            raise AssertionError("process reordering or missing group")
        for i, name in enumerate(names):
            value = record["groups"][name]
            expected = (i - pair // 2 * 3) % len(names)
            if pair % 2:
                expected = len(names) - 1 - expected
            if ([value["calls"], value["check"]] != manifest["summary"][i] or
                    value["turn"] != expected or type(value["ns"]) is not int or value["ns"] <= 0):
                raise AssertionError("inconsistent result")
            table[name][key].append(value["ns"] / value["calls"])
    results = {}
    for name, obs in table.items():
        rows = {}
        for ref in VARIANTS[:-1]:
            deltas = [(x / y - 1.0) * 100 for x, y in zip(obs["ra"], obs[ref], strict=True)]
            wins = sum(x < 0 for x in deltas)
            losses = sum(x > 0 for x in deltas)
            centre = median(deltas)
            rows[ref] = {"faster": wins, "slower": losses, "median_pct": round(centre, 5),
                         "min_pct": round(min(deltas), 5), "max_pct": round(max(deltas), 5),
                         "clear": "faster" if wins == 8 and centre <= -1 else
                                  "slower" if losses == 8 and centre >= 1 else "mixed"}
        results[name] = {"median_ns": {k: round(median(v), 5) for k, v in obs.items()}, "ra": rows}
    return results


def report(dest):
    manifest = json.loads((dest / "manifest.json").read_text())
    started = json.loads((dest / "started.json").read_text())
    if started["manifest_sha256"] != sha_file(dest / "manifest.json"):
        raise AssertionError("manifest mismatch")
    raw = [json.loads(line) for line in (dest / "raw.jsonl").read_text().splitlines()]
    result = summarize(manifest, raw)
    write_new(dest / "receipt.json", {"manifest": manifest, "started": started, "raw": raw, "result": result})
    return result


def verify_receipt(path):
    from benchmarks.signed_all import WIDTH_IMAGES
    from patcher.packed_roots import RA

    data = json.loads(path.read_text())
    manifest = data["manifest"]
    encoded = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    if (sha(encoded) != data["started"]["manifest_sha256"] or
            manifest["plan_sha256"] != sha_file(PLAN) or
            manifest["native_source_sha256"] != sha_file(NATIVE) or
            manifest["calls_per_group"] != 131072):
        raise AssertionError("changed archived plan")
    fixtures = manifest["fixtures"]
    if ({k: v["image_sha256"] for k, v in fixtures.items()} != WIDTH_IMAGES or
            len({v["runner_sha256"] for v in fixtures.values()}) != 1 or
            manifest["proof"]["compact_ra"]["image_sha256"] != RA.product):
        raise AssertionError("unexpected control or candidate")
    counts = manifest["input_counts"]
    names = manifest["groups"]
    if set(counts) != set(names) or len(counts) != len(names):
        raise AssertionError("missing group")
    for name, (n, _) in zip(names, manifest["summary"], strict=True):
        size = counts[name]
        if size < 1 or n != ((131072 + size - 1) // size) * size:
            raise AssertionError("incorrect total calls")
    if manifest["cohort"] == "legacy":
        proofs = [("legacy", manifest["proof"])]
        if manifest["proof"]["damage"] != {k: {"a": 5, "b": 19, "c": 1} for k in VARIANTS}:
            raise AssertionError("negative control failed")
    elif manifest["cohort"] == "captured":
        windows = manifest["proof"]["windows"]
        if ([w["call_window"]["first"] for w in windows] != [31, 1801, 3451] or
                not all(w["separate_root_capture"]["agrees"] for w in windows)):
            raise AssertionError("incomplete windows")
        proofs = [(f'tick{w["call_window"]["first"]}', w["proof"]) for w in windows]
    else:
        raise AssertionError("unknown cohort")
    expected = {}
    for prefix, row in proofs:
        if (row["calls"] != sum(row["routes"].values()) or row["images"] != list(VARIANTS)
                or not row["detailed"] or row["events_per_image"] <= 0):
            raise AssertionError("missing event comparison")
        expected[prefix + "_all"] = row["calls"]
        for route in ("a", "bc", "other"):
            if route in row["routes"]:
                expected[prefix + "_" + route] = row["routes"][route]
    if list(expected) != names or expected != counts:
        raise AssertionError("different parent routes")
    recomputed = summarize(manifest, data["raw"])
    if recomputed != data["result"]:
        raise AssertionError("changed aggregate")
    return recomputed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    verbs = parser.add_subparsers(dest="command", required=True)
    preflight = verbs.add_parser("prepare")
    preflight.add_argument("dest", type=Path)
    preflight.add_argument("--calls", type=Path)
    preflight.add_argument("--roots", type=Path)
    preflight.add_argument("--receipt", type=Path, help="compare a fresh non-timed build to this archive")
    timed = verbs.add_parser("measure")
    timed.add_argument("dest", type=Path)
    timed.add_argument("--cpu", required=True, type=int)
    verbs.add_parser("report").add_argument("dest", type=Path)
    verbs.add_parser("verify").add_argument("receipt", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        if bool(args.roots) != bool(args.calls):
            parser.error("--roots and --calls are required together")
        sources, additions = registered_sources()
        result = prepare(args.dest, sources, additions, 131072, args.calls, args.roots)
        if args.receipt:
            verify_receipt(args.receipt)
            if result != json.loads(args.receipt.read_text())["manifest"]:
                raise AssertionError("non-timed reconstruction differs")
    elif args.command == "measure":
        measure(args.dest, args.cpu)
        return
    elif args.command == "report":
        result = report(args.dest)
    else:
        result = verify_receipt(args.receipt)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
