"""Certify integer roots, the exact empty release and native insertion paths.

Run with python3 -B -m verification.mutation_refinement ORIGINAL CANDIDATE.
No executable is started or installed. The optional prior argument accepts
older Linux research images for diagnosis only.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from patcher import build, ORIGINAL
from . import blocks, mutation_refinement_release as release
from . import mutation_refinement_roots as roots


def native_paths(stock, candidate):
    """Require all side-effecting modifiers to use the original bodies.

    The two ID searches have a separate certificate. Nothing in the
    insertion helpers, temporary-record construction, marker updates or
    ownership transfers can inherit its proof from the search certificate.
    """
    roots.require(sha256(stock).hexdigest() == ORIGINAL, "original ELF identity")
    result = {}
    for name, start, stop, scans in (
        ("filter_append_retain_link", 0xa2acb0, 0xa2b850, ()),
        ("merge_append", 0xa37c90, 0xa38400, ("combine", "scale")),
    ):
        allowed = bytearray(stock[start:stop])
        length = len(allowed)
        for scan in scans:
            _, pc, end, *_ = build.PRECISE_SCANS[scan]
            roots.require(start <= pc < end <= stop, "search range", scan)
            allowed[pc-start:end-start] = candidate[pc:end]
            length -= end-pc
        roots.require(allowed == candidate[start:stop], "native modifier path", name)
        result[name] = dict(start=hex(start), stop=hex(stop), equal_bytes=length,
                            separate_searches=list(scans))
    return result


def controls(stock, candidate):
    """Alter the mapped code only. Independent checks must notice each error."""
    results = []
    for site, (reg, *_) in roots.LOOPS.items():
        pc, end = build.SITES[site][1:3]
        if candidate[pc:end] == stock[pc:end]:
            continue
        start = roots.redirect(candidate, pc, end)
        original = roots.Run(stock, site)
        for label, offset, change, n in (
            ("missing_initial_one", 0x14, b"\0", 16),
            ("clobbered_rcx", 0x24, b"\x90"*3, 16),
            ("lost_signed_fallback", 6, b"\x90"*2, roots.SIGN),
        ):
            broken = roots.Run(candidate, site)
            broken.vm.mem_write(blocks.B+start+offset, change)
            state = blocks.registers(Random(27144646)) | {reg: n}
            expected, actual = original.run(state), broken.run(state)
            different = [k for k in expected if expected[k] != actual[k]]
            roots.require(different, "surviving negative control", site, label)
            results.append(dict(site=site, damage=label, differences=different))

    if candidate[release.SITE:release.MISS] != stock[release.SITE:release.MISS]:
        start = roots.redirect(candidate, release.SITE, release.MISS)
        reference = release.Trace(stock)
        for label, offset, change, rows, fault in (
            ("missing_return_word", 0x1a, b"\x90"*5, (0,), None),
            ("stale_rsi", 0x1f, b"\x90"*3, (0,), "row"),
            ("reversed_cmp", 0x26, bytes.fromhex("4c 39 eb"), (0,), "receiver"),
            ("mutable_slot_read", 0x48, bytes.fromhex("3b 48 60"), (release.MUTABLE,), None),
        ):
            trial = release.Trace(candidate)
            trial.vm.mem_write(blocks.B+start+offset, change)
            a, b = (g.run(rows, fault) for g in (reference, trial))
            different = [k for k in a if a[k] != b[k]]
            roots.require(different, "surviving release control", label)
            results.append(dict(site="release_hint", damage=label, differences=different))
    return results


def release_diagnosis(stock, image):
    """The same minimal event cuts on a historical candidate."""
    original, trial = release.Trace(stock), release.Trace(image)
    results = {}
    for name, rows, stop in (("hit", (0,), None), ("next_row_fault", (0,), "row"),
                             ("next_receiver_fault", (0,), "receiver"),
                             ("mutable_table", (release.MUTABLE,), None)):
        left, right = (vm.run(rows, stop) for vm in (original, trial))
        changed = {k: [hex(left["state"][k]), hex(right["state"][k])]
                   for k in left["state"] if left["state"][k] != right["state"][k]}
        results[name] = dict(changed=changed, events_equal=left["events"] == right["events"],
                             callback_states_equal=left["callbacks"] == right["callbacks"],
                             return_words=[hex(r["residue"]) for r in (left, right)])
    return results


def verify(stock, candidate):
    native = native_paths(stock, candidate)
    return dict(original=sha256(stock).hexdigest(), candidate=sha256(candidate).hexdigest(),
                native=native, roots=roots.verify(stock, candidate),
                release=release.verify(stock, candidate), controls=controls(stock, candidate))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--prior", action="append", type=Path, default=[])
    args = parser.parse_args()
    stock = args.original.read_bytes()
    report = verify(stock, args.candidate.read_bytes())
    for path in args.prior:
        image = path.read_bytes()
        report.setdefault("prior", {})[sha256(image).hexdigest()] = release_diagnosis(stock, image)
    print(json.dumps(report, indent=2, sort_keys=True))
