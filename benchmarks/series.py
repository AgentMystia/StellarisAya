"""Run or audit the six independent processes in v20-plan.zh-CN.md."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from . import annual, paired

ORDER = (("stock", "stock-a"), ("v9", "v9-a"), ("v20", "v20-a"),
         ("v20", "v20-b"), ("v9", "v9-b"), ("stock", "stock-b"))


def execute(game, fixture, directory, platform):
    """Launch one fresh controller per game, never replacing an earlier run."""
    directory.mkdir(mode=0o700, parents=True)
    for version, label in ORDER:
        print("Starting", label, file=sys.stderr, flush=True)
        cmd = [sys.executable, "-Bu", "-m", "benchmarks.annual",
               game, version, fixture, directory / label]
        if platform:
            cmd.append("--platform")
        with (directory / (label + ".log")).open("xb") as output:
            subprocess.run(cmd, stdout=output, stderr=subprocess.STDOUT, check=True)


def compare(rows):
    if len(rows) != len(ORDER):
        raise ValueError("expected six runs")
    for row, (version, label) in zip(rows, ORDER, strict=True):
        if (row["id"], row["image"]) != (label, annual.IMAGES[version]):
            raise ValueError("incorrect process order or image")
        if "annual_logs" not in row:
            raise ValueError("missing annual log interval")
    results = {}
    for i, name in enumerate(("stock", "v9")):
        group = [rows[i], rows[2], rows[3], rows[-1-i]]
        report = paired.summary(group)
        del report["runs"]
        results[name] = report
    return dict(runs=rows, comparisons=results,
                scope="The comparisons share the same two v20 observations. "
                      "Each control occurs only once. Do not pool the comparisons.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--execute", nargs=2, type=Path, metavar=("GAME", "FIXTURE"))
    parser.add_argument("--platform", action="store_true")
    args = parser.parse_args()
    if args.execute:
        execute(*args.execute, args.directory, args.platform)
    rows = [paired.observation(args.directory / name, version) for version, name in ORDER]
    print(json.dumps(compare(rows), sort_keys=True, indent=1))
