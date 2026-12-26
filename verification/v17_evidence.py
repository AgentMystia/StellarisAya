"""Rebuild v17 and write the six offline reports and their receipt under build/v17."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import aya
from patcher import ORIGINAL, V17

COUNT, SEED = 8192, 462202612
PARTS = ("suite", "scans", "first_match", "future", "stores", "visibility")


def coverage(result):
    scans = result["scans"]
    suite = result["suite"]
    assert scans["stock"] == suite["images"][0] == ORIGINAL
    assert scans["candidate"] == suite["images"][-1] == suite["incoming"]["image"] == V17
    assert result["future"]["sha256"]["candidate"] == V17
    sites = scans["sites"]
    simd = [sites[k] for k in scans["simd"]]
    scalar = [sites[k] for k in scans["scalar"]]
    others = scans["direct_entries"]["other_sites"]
    markers = suite["marker_schedules"]["cases"]
    proofs = list(scans["proofs"].values()) + list(scans["scalar_proofs"].values())
    return dict(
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


def encode(data):
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode()


def write(result, folder):
    counts = coverage(result)
    files = {f"v17-{part}.json": encode(result[part]) for part in PARTS}
    receipt = dict(
        build=27144646, original=ORIGINAL, candidate=V17, count=COUNT, seed=SEED,
        native_unwind=True, sites=counts["searches"] + counts["other"], coverage=counts,
        evidence={name: sha256(data).hexdigest() for name, data in files.items()},
        scope="Offline checks on the linked ELF under the documented function contracts. "
              "Normal and fault counts exclude the separately reported SIMD extensions. "
              "No live release decision or universal scheduling claim.",
    )
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    path = folder / "proof-receipt-v17.json"
    path.write_bytes(encode(receipt))
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    result = aya.compile_and_check(args.executable.expanduser().absolute(), True, COUNT, SEED,
                                   native_unwind=True, v11="v17")
    print(write(result, aya.V17_OUTPUT.parent / "evidence"))
