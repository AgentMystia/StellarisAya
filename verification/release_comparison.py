"""Offline stock, v9 and v30d comparison for Linux 27144646.

Run python3 -B -m verification.release_comparison STOCK V9 V30D. The three
arguments are complete ELF files. No manifest, recorded answers, live game,
or reconstruction of an earlier candidate is needed. The name publication
and delayed store scenarios are controlled interleavings in Unicorn.
"""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, build, unwind
from patcher.release import PRODUCT, V9
from . import (blocks, fourth_cases, fourth_paths, length_refinement, motion_local,
               motion_review, mutation_refinement_roots as roots, script_flag, tangent_faults)
from .root_flow import require


IDENTITIES = {"stock": ORIGINAL, "v9": V9, "v30d": PRODUCT}


def layout(data):
    elf = ELFFile(BytesIO(data))
    loads = [dict(address=hex(p["p_vaddr"]), offset=hex(p["p_offset"]),
                  flags=p["p_flags"], file_bytes=p["p_filesz"], memory_bytes=p["p_memsz"])
             for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    return dict(file_bytes=len(data), loads=loads, unwind_entries=len(unwind.index(elf)))


def changes(stock, trial, intervals):
    """Partition all changed bytes at pre-existing file offsets, including padding."""
    require(len(trial) >= len(stock), "truncated file")
    remaining = set()
    for pos in range(0, len(stock), 4096):
        left = stock[pos:pos+4096]
        right = trial[pos:pos+len(left)]
        if left != right:
            remaining.update(pos+i for i, (x, y) in enumerate(zip(left, right, strict=True))
                             if x != y)
    counts = {}
    end = 0
    for name, (lo, hi) in sorted(intervals.items(), key=lambda row: row[1][0]):
        require(end <= lo < hi <= len(stock), "invalid or overlapping interval", name)
        end = hi
        region = range(lo, hi)
        count = len(remaining.intersection(region))
        require(count, "unchanged region", name)
        counts[name] = count
        remaining.difference_update(region)
    require(not remaining, "unclassified byte changes", sorted(remaining)[:5])
    return counts


def scope(stock, v9, v30d):
    old_sites = {name: (start, stop) for name, (_, start, stop, *_) in build.SITES.items()}
    # v9 expands the original executable segment into previously unused
    # space and moves its program headers. Keep these apart from edits in
    # original instruction ranges and from bytes beyond the original EOF.
    old = ELFFile(BytesIO(v9))
    ph = old["e_phoff"]
    extra = {"elf_header": (0, old["e_ehsize"]),
             "program_headers": (ph, ph + old["e_phentsize"] * old["e_phnum"]),
             "extended_text": (build.RX_END, build.LIMIT)}
    counts = changes(stock, v9, old_sites | extra)
    other = {name: counts.pop(name) for name in extra}
    legacy = roots.shape(stock, v9)
    current = motion_local.shape(stock, v30d)
    sites = {name: (start, stop) for name, (_, start, stop, *_) in motion_local.SITES.items()}
    require(current == changes(stock, v30d, sites), "v30d extent")
    # These checks bind the integer arguments to the linked instructions.
    # Whole-image entry, unwind and native tests remain in motion_local.audit.
    motion_review.wave_relation(stock, v30d)
    arithmetic = motion_local.arithmetic()
    return {
        "v9": dict(sites=counts, site_bytes_changed=sum(counts.values()),
                   other_changed_bytes=other, appended_file_bytes=len(v9)-len(stock),
                   coordinate_loops=legacy),
        "v30d": dict(sites=current, site_bytes_changed=sum(current.values()),
                     other_changed_bytes={}, appended_file_bytes=0,
                     seed_checks=arithmetic["queries"], wave_quotients_checked=5),
    }


def coordinate_control(images):
    """The same three ELFs should agree at normal exits AND original #DE PCs."""
    normal = [0, 1, 2, 3, 199728, 199729, 99864**2, 10**10, (1 << 63)-1, 1 << 63]
    faults = tangent_faults.witnesses()
    flags = (0x202, 0xad7)
    sites = roots.LOOPS | {"root_d": fourth_paths.SITE}
    pcs = {}
    for name, (reg, _, _, wide, *_) in sites.items():
        rng = Random(27144646)
        runners = [fourth_cases.machine(raw) if name == "root_d" else roots.Run(raw, name)
                   for raw in images.values()]
        for n in normal + faults:
            for status in flags:
                state = blocks.registers(rng) | {reg: n, "eflags": status}
                results = [r.run(state) for r in runners]
                require(results[0] == results[1] == results[2], "root registers", name, n)
                require(all(r.faults == ([0] if n in faults else []) for r in runners),
                        "root exception", name, n)
                if n in faults:
                    require(results[0]["rip"] == blocks.B+wide+5 and results[0]["rsi"] == 0,
                            "IDIV state", name, n)
                    pcs[name] = hex(results[0]["rip"] - blocks.B)
    return dict(normal_words=list(map(hex, normal)), fault_words=len(faults),
                initial_flags=list(map(hex, flags)), division_pcs=pcs,
                normal_per_elf=len(normal)*len(flags)*len(sites),
                exceptions_per_elf=len(faults)*len(flags)*len(sites),
                compared="General registers, instruction pointer, EFLAGS and exception number "
                         "at each loop exit or #DE in Unicorn. No data reads or writes.")


def observations(image):
    # A matching first row and a distinct second row. Only the count of
    # already allocated membership entries changes at the common boundary.
    probe = length_refinement.Publication(image)
    names = {f"{initial}_to_{final}": probe.run_case(second=b"bar", initial=initial, final=final)
             for initial in (0, 1) for final in (0, 1)}
    return dict(names=names, marker=script_flag.run(image))


def check_observations(results):
    stock, v9 = results["stock"], results["v9"]
    require(results["v30d"] == stock, "v30d changed the stock observations")
    require(set(stock["names"]) == set(v9["names"]) == {"0_to_0", "0_to_1", "1_to_0", "1_to_1"},
            "membership schedules")
    for case, original in stock["names"].items():
        legacy = v9["names"][case]
        initial, final = (int(n) for n in case.split("_to_"))
        require(original["events"] == ["publish", "owner"] and original["winner"] == "first"
                and original["bcmp"] == [3], "stock name access", case)
        require(legacy["events"] == ["owner", "publish"] + ["owner"] * initial
                and legacy["winner"] == ("first" if initial else "null"), "v9 name access", case)
        for row, found in ((original, final), (legacy, initial and final)):
            require((row["result"], row["again"]) == ((2, 0) if found else (13, 1)),
                    "name continuation", case)
    a, b = stock["marker"], v9["marker"]
    require((a["writes"], b["writes"]) == (1, 0), "repeated marker stores")
    require(a["before"] == b["before"] == b["after"] ==
            dict(word="0x20000102", diagnostic="0x27447e1", leaf=0), "early marker")
    require(a["after"] == dict(word="0x20000002", diagnostic="0x27446dd", leaf=2),
            "delayed marker")


def verify(stock, v9, v30d):
    images = dict(stock=stock, v9=v9, v30d=v30d)
    digests = {name: sha256(blob).hexdigest() for name, blob in images.items()}
    require(digests == IDENTITIES, "expected stock, v9, v30d for Linux 27144646", digests)
    layouts = {name: layout(blob) for name, blob in images.items()}
    require(layouts["stock"] == layouts["v30d"], "v30d ELF layout")
    edits = scope(stock, v9, v30d)
    results = {name: observations(blob) for name, blob in images.items()}
    check_observations(results)
    return dict(sha256=digests, layout=layouts, edits=edits, observed=results,
                coordinate_control=coordinate_control(images),
                conditions=dict(
                    names=dict(key="foo", rows=["foo", "bar"], member=0, initial_result=13,
                               published_at="0x1076247", stop="0x107627b",
                               schedule="Set the membership count at the common validity check. "
                                        "Each event named owner is a read of that count."),
                    marker=dict(row=script_flag.ROW, token=hex(script_flag.TOKEN), amount=5000,
                                marker_pc="0xa380f9", parser_pc="0xa25bef",
                                schedule="Publish the second same-value store, if issued, before "
                                         "or after the parser sets bit 8. Invoke the diagnostic "
                                         "on a constructed list and stop before logging."),
                    scope="ELF instructions in Unicorn with synthetic objects and modeled imports. "
                          "The schedules are imposed. No joint gameplay reachability, timing "
                          "or full-release equivalence is inferred from these examples."))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    for label in IDENTITIES:
        parser.add_argument(label, type=Path)
    args = parser.parse_args()
    report = verify(*(getattr(args, label).read_bytes() for label in IDENTITIES))
    print(json.dumps(report, indent=2, sort_keys=True))
