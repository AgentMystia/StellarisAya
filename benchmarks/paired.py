"""Audit a fixed four-process cloud series, including unmatched observations."""
import argparse
import json
from pathlib import Path
import re
from statistics import median
from zipfile import ZipFile

from .annual import IMAGES, LOGS, PROFILE, timings
from .snapshots import digest, read_save

STAMP = re.compile(rb"^\[\d\d:\d\d:\d\d\]")


def logs(profile, *, interval=None):
    """Retain ordering and every byte except the wall-clock prefix and EOL."""
    reports = {}
    for name in LOGS:
        raw = (profile / "logs" / f"{name}.log").read_bytes()
        if interval is not None:
            before, after = ((interval / t / f"{name}.log").read_bytes() for t in ("before", "after"))
            if not raw.startswith(after) or not after.startswith(before):
                raise ValueError(f"{name}.log is not append-only in {interval.name}")
            raw = after[len(before):]
        lines = [STAMP.sub(b"", line) for line in raw.splitlines()
                 if b"Performance run took" not in line]
        reports[name] = dict(lines=len(lines), sha256=digest(b"\n".join(lines)))
    return reports


def cgroup(run):
    def counters(filename):
        lines = (run / filename).read_text().splitlines()
        return {name: int(value) for name, value in (line.split() for line in lines)}
    before, after = counters("before.txt"), counters("after.txt")
    return {k: after[k] - before[k] for k in (
        "usage_usec", "nr_periods", "nr_throttled", "throttled_usec")}


def checkpoint(path):
    snapshot = read_save(path)
    with ZipFile(path) as z:
        meta = digest(z.read("meta"))
    # Container timestamps are not gameplay observations.
    data = snapshot.summary()
    del data["save"]
    return dict(meta=meta, **data)


def seconds(line):
    result = re.search(rb"Performance run took\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds|seconds|s)\b", line)
    if not result or float(result[1]) <= 0:
        raise ValueError(f"unrecognized engine timing {line!r}")
    return float(result[1]) / (1000 if result[2].startswith(b"m") else 1)


def observation(run, version):
    profile = run / PROFILE
    settings = json.loads((run / "inputs.json").read_bytes())
    image = settings.pop("image")
    if image != IMAGES[version]:
        raise ValueError(f"unexpected image in {run.name}")
    line, = timings(profile)
    source, = (profile / "save games").glob("*/ayabase.sav")
    if digest(source.read_bytes()) != settings["save"]:
        raise ValueError(f"input changed in {run.name}")
    start, end = (checkpoint(source.with_name(name + ".sav")) for name in ("ayastart", "ayaend"))
    y, m, d = start["date"].split(".")
    if end["date"] != f"{int(y)+1}.{m}.{d}" or end["tick"] != 0:
        raise ValueError(f"unexpected end of year in {run.name}")
    auto = {p.stem: checkpoint(p) for p in sorted(source.parent.glob("autosave*.sav"))}
    system = (profile / "logs/system.log").read_bytes()
    renderer, = re.findall(rb"^OpenGL Renderer: (.+?)[\r]*$", system, re.M)
    settings["renderer"] = renderer.decode()
    row = dict(id=run.name, image=image, inputs=settings, seconds=seconds(line),
               cgroup=cgroup(run), start=start, end=end, autosaves=auto, logs=logs(profile))
    if (run / "before").exists() or (run / "after").exists():
        row["annual_logs"] = logs(profile, interval=run)
    return row


def pairs(rows):
    if len(rows) != 4 or len({row["id"] for row in rows}) != 4:
        raise ValueError("expected four independent processes")
    if len({row["image"] for row in rows}) != 2:
        raise ValueError("expected two different images")
    if rows[0]["image"] != rows[3]["image"] or rows[1]["image"] != rows[2]["image"]:
        raise ValueError("unexpected order")
    out = []
    fields = ["inputs", "start", "autosaves", "end", "logs"]
    if any("annual_logs" in row for row in rows):
        if not all("annual_logs" in row for row in rows):
            raise ValueError("missing annual log interval")
        fields.append("annual_logs")
    for baseline, trial in ((rows[0], rows[1]), (rows[3], rows[2])):
        different = [k for k in fields if baseline[k] != trial[k]]
        change = None
        if "inputs" not in different:
            change = 100 * (trial["seconds"] / baseline["seconds"] - 1)
        out.append(dict(baseline=baseline["id"], trial=trial["id"],
                        differences=different, time_change_pct=change))
    return out


def spread(rows):
    """Within-image range for the two launches, without estimating a CI."""
    if rows[0]["inputs"] != rows[1]["inputs"]:
        return None
    samples = [r["seconds"] for r in rows]
    midpoint = median(samples)
    return dict(median_seconds=midpoint, slowest_seconds=max(samples),
                range_pct=100 * (max(samples) - min(samples)) / midpoint)


def summary(rows):
    comparisons = pairs(rows)
    matched = [p["time_change_pct"] for p in comparisons if not p["differences"]]
    changes = [p["time_change_pct"] for p in comparisons if p["time_change_pct"] is not None]
    return dict(pairs=comparisons, all_pairs=len(changes), matched_pairs=len(matched),
                all_median_pct=median(changes) if len(changes) >= 2 else None,
                matched_median_pct=median(matched) if len(matched) >= 2 else None,
                baseline=spread([rows[0], rows[3]]), trial=spread(rows[1:3]),
                scope="Matched means equal recorded inputs, checkpoints and normalized logs. "
                      "The logs do not provide a complete history of decisions and effects. "
                      "Two pairs describe this host only.",
                runs=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs=4, type=Path)
    parser.add_argument("--baseline", choices=IMAGES, default="stock")
    parser.add_argument("--trial", choices=IMAGES, default="v18")
    args = parser.parse_args()
    order = (args.baseline, args.trial, args.trial, args.baseline)
    rows = [observation(run, version) for run, version in zip(args.runs, order, strict=True)]
    print(json.dumps(summary(rows), indent=1, sort_keys=True))
