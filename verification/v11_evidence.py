"""Write the v11 evidence files and bind them into a local receipt.

Run from the StellarisAya directory with the four images available:
  python3 -I -B verification/v11_evidence.py ORIGINAL V9 V10 V11

Inside the development container the source tree is read-only: point
AYA_EVIDENCE and AYA_RESULTS at directories under build/ and copy the
files back on the host.

This local receipt requires the lab and reruns the unit tests and summaries.
For source-only offline checks use aya.py verify --v11.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verification import v11_suite
from patcher.build import SITES

LAB = ROOT.parent / "static-recompile" / "verification"
EVIDENCE = Path(os.environ.get("AYA_EVIDENCE", ROOT / "evidence"))
RESULTS = Path(os.environ.get("AYA_RESULTS", LAB.parent / "results"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def test_count(directory, pattern):
    command = [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(directory), "-p", pattern]
    result = subprocess.run(command, cwd=ROOT if directory == ROOT else ROOT.parent,
                            stderr=subprocess.PIPE, text=True)
    print(result.stderr, file=sys.stderr, end="")
    result.check_returncode()
    count = int(re.search(r"Ran (\d+) tests? in ", result.stderr).group(1))
    if not count or 'skipped=' in result.stderr:
        raise ValueError(f"incomplete tests: {pattern}")
    return count


def offline(suite):
    copy = {k:suite[k] for k in ("differential","capacity","guard_matrix","append_pair",
                                "guard_negatives","scope")}
    header = {k:suite["header"][k] for k in ("guard","proof")}
    header.update({k:suite[k] for k in ("inline","invalid_view","key_overlap","merge")})
    return dict(suite=suite, copy=copy, filter=suite["structure"], header=header,
                **{"ordered-copy":suite["copy"], "stream-overlay":suite["overlay"]})


def collect_tests():
    return dict(package=test_count(ROOT, "test*.py"),
                lab=[test_count(LAB, pattern) for pattern in ("test_*.py","*_test.py")])


def serial_matches(row):
    return bool(row["pairs"]) and all(pair["observations_equal"] is True for pair in row["pairs"])


def release_checks(live, *, candidate='v11'):
    """Do not turn a successful evidence refresh into release approval."""
    dates = {"2200.01.01", "2274.03.07", "2310.03.25", "2320.03.25"}
    gates = live["bench"]["gates"]
    serial = live["serial"]
    if gates.keys() != dates or serial.keys() != dates:
        raise ValueError("incomplete release scenes")
    decade = live["decade"]
    left, right = (decade[k] for k in ("origDec10",candidate+"Dec10"))
    checks = {
        "serial_ai": all(map(serial_matches, serial.values())),
        "late_histories": live["histories"]["current_only"]["same_observed_set"],
        "default_decade": (left["trial"]["inputs"] == right["trial"]["inputs"] and
                           all(left[k] == right[k] for k in ("checkpoints","retained_autosaves","decisions_sha256",
                                                             "effects_sha256","errors_sha256"))),
        "default_years": all(g[candidate+"_matches_original"] is True for g in gates.values()),
        "nonregression_vs_v9": all(g["not_worse_than_v9"] is True for g in gates.values()),
    }
    matched = [g["matched_not_worse_than_v9"] for g in gates.values()]
    checks["matched_nonregression_vs_v9"] = (False if False in matched else
                                             None if None in matched else True)
    return checks


def main(original, v9, v10, v11):
    # The lab and unit suites run in their own processes. Only this process
    # writes the evidence, after all three independent inputs are complete.
    cmd = [sys.executable, "-I", "-B", LAB/"v11_lab.py", os.environ.get("AYA_SERIAL_PREFIX","qa11")]
    with ThreadPoolExecutor(max_workers=2) as workers:
        counts = workers.submit(collect_tests)
        lab = workers.submit(subprocess.check_output, cmd, cwd=ROOT.parent)
        suite = v11_suite.verify(*(Path(p).read_bytes() for p in (original, v9, v10, v11)))
        tests = counts.result()
        live = json.loads(lab.result())
    records = offline(suite)
    records.update(live)
    # Hash only what this invocation computed. No existing output file
    # or hand-edited build/*.json can supply a missing observation.
    files = {}
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    for key, data in records.items():
        path = EVIDENCE/f"v11-{key}.json"
        payload = (json.dumps(data, indent=1, sort_keys=True)+"\n").encode()
        path.write_bytes(payload)
        files[path.name] = digest(payload)
    ordered = sum(site[0] != "mark" for site in SITES.values())
    gates = live["bench"]["gates"]
    serial = {date:serial_matches(row) for date,row in live["serial"].items()}
    receipt = dict(zip(("stock","v9","v10","v11"), suite["images"], strict=True))
    checks = release_checks(live)
    failures = [key for key,ok in checks.items() if ok is not True]
    receipt.update(default_image="v9", release_checks=checks, blockers=failures,
                   nonregression_vs_v9={d:g["not_worse_than_v9"] for d,g in gates.items()},
                   builds={"v9":dict(sites=len(SITES)), "v10":dict(sites=ordered),
                           "v11":dict(sites=ordered)}, tests=tests, evidence=files,
                   controlled_ticks=live["decade"]["v11_vs_original"]["synchronous"],
                   serial_observations_equal=serial,
                   late_observed_sets=live["histories"]["current_only"],
                   matched_nonregression_vs_v9={d:g["matched_not_worse_than_v9"] for d,g in gates.items()},
                   scope="Recomputed local evidence. The original is the sole behavioral oracle. "
                         "Null indicates no matched measurements. No default-thread equivalence claim.")
    RESULTS.mkdir(parents=True, exist_ok=True)
    text = json.dumps(receipt, indent=1, sort_keys=True)
    (RESULTS/"proof-receipt-v11.json").write_text(text+"\n")
    print(text)
    if failures:
        raise SystemExit("Default release blocked: " + ", ".join(failures))


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
