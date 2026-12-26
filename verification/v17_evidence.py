"""Rebuild a SIMD image and write the offline reports and receipt under build/VERSION."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import aya
from patcher import ORIGINAL, RESEARCH, SINGLE_PASS_BUILDS, SIMD_BUILDS
from .contracts import SERIAL_SIMD

COUNT, SEED = 8192, 462202612
PARTS = ("suite", "scans", "first_match", "future", "stores", "visibility")
IMAGES = {v: RESEARCH[v] for v in sorted(SIMD_BUILDS)}


def coverage(result, version="v17"):
    scans = result["scans"]
    suite = result["suite"]
    assert scans["stock"] == suite["images"][0] == ORIGINAL
    assert scans["candidate"] == suite["images"][-1] == suite["incoming"]["image"] == IMAGES[version]
    assert result["future"]["sha256"]["candidate"] == IMAGES[version]
    sites = scans["sites"]
    simd = [sites[k] for k in scans["simd"]]
    scalar = [sites[k] for k in scans["scalar"]]
    others = scans["direct_entries"]["other_sites"]
    markers = suite["marker_schedules"]["cases"]
    proofs = list(scans["proofs"].values()) + list(scans["scalar_proofs"].values())
    counts = dict(
        searches=len(sites), other=len(others),
        normal=sum(s["normal"] for s in sites.values()),
        faults=sum(s["faults"] for s in sites.values()),
        block_masks=sum(s["block_masks"] for s in simd),
        page_edges=sum(s["page_edges"] for s in simd),
        unreadable_first=sum(s["unreadable_first"] for s in simd),
        maximum_count_hit=sum(s["maximum_count_hit"] for s in simd),
        search_mutations=(sum(map(len, scans["negative_sites"].values())) +
                          sum(len(s["negative_sites"]) for s in scalar)),
        dynamic_controls=(sum(len(s["dynamic_controls"]) for s in simd) +
                          sum(s["early_read"] + s["flags"] for s in scalar)),
        search_obligations={answer: sum(list(p.values()).count(answer) for p in proofs)
                            for answer in ("unsat", "sat")},
        copies=suite["differential"]["cases"], shared=sorted(suite["shared"]),
        marker_schedules={k: sum(row[k] for row in markers)
                          for k in ("pairs", "blocks", "v9_text_differences")},
        getter_prefixes=result["visibility"]["prefixes"],
        protected_stores_and_loads=sum(len(rows) - 1 for rows in result["stores"]["prefixes"].values()),
        v12u_first_match=len(result["first_match"]),
    )
    if version in SINGLE_PASS_BUILDS:
        cases = result["interference"]
        assert set(cases) == SERIAL_SIMD
        counts["v17_interference"] = {key: sum(row[key] for row in cases.values())
                                     for key in ("controls", "changed_exit", "changed_flags")}
    if version == "v19":
        groups = list(scans["ordered_reads"].values())
        assert sorted(site for group in groups for site in group["sites"]) == scans["scalar"]
        counts["ordered_reads"] = {
            answer: sum(list(g["obligations"].values()).count(answer) for g in groups)
            for answer in ("unsat", "sat")}
    return counts


def encode(data):
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode()


def write(result, folder, version="v17"):
    counts = coverage(result, version)
    parts = PARTS + ("interference",) if version in SINGLE_PASS_BUILDS else PARTS
    files = {f"{version}-{part}.json": encode(result[part]) for part in parts}
    receipt = dict(
        build=27144646, original=ORIGINAL, candidate=IMAGES[version], count=COUNT, seed=SEED,
        native_unwind=True, sites=counts["searches"] + counts["other"], coverage=counts,
        evidence={name: sha256(data).hexdigest() for name, data in files.items()},
        scope="Offline checks on the linked ELF under the documented function contracts. "
              "Normal and fault counts exclude the separately reported SIMD extensions. "
              "No live release decision or universal scheduling claim.",
    )
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    path = folder / f"proof-receipt-{version}.json"
    path.write_bytes(encode(receipt))
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--version", choices=IMAGES, default="v17")
    args = parser.parse_args()
    result = aya.compile_and_check(args.executable.expanduser().absolute(), True, COUNT, SEED,
                                   native_unwind=True, v11=args.version)
    print(write(result, aya.ROOT / "build" / args.version / "evidence", args.version))
