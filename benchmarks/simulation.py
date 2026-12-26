"""Validate independent process records and compute paired simulation results."""

import argparse
import csv
from itertools import permutations
import json
from math import ceil, comb, floor, isfinite
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
V8 = "07628dd1c4abbec8f35a196a5d96ff3116126f3123a6ca5b827c686a6f5c223b"
COLUMNS = {
    "year": ("year_s", "idle_ms", "full_ms", "full_p95_ms", "full_p99_ms", "drag_peak_ms"),
    "sim": ("year_s",),
    "play": ("days30_s", "single_ms", "system_idle_ms", "system_full_ms", "playing_ms", "playing_p95_ms"),
}
SCENES = {
    "simulation-year.tsv": "year",
    "simulation-repeat.tsv": "year",
    "simulation-direct.tsv": "sim",
    "simulation-early.tsv": "sim",
    "simulation-late.tsv": "sim",
    "simulation-play.tsv": "play",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def paired_interval(gains):
    """Distribution-free central interval for the population median of paired gains.

    For independent continuous measurements the number below the median is
    Binomial(n, 1/2). Report actual coverage, or None for too few rounds.
    """
    values = sorted(gains)
    n = len(values)
    count = 1 << n
    tails = 0
    result = None
    for k in range(n // 2):
        tails += 2 * comb(n, k)
        if 20 * tails > count:
            break
        result = dict(low=values[k], high=values[-k-1], coverage=1 - tails / count)
    return result


def verify_schedule(records):
    """Each complete cycle contains all possible orders once."""
    builds = sorted({r["build"] for r in records})
    size = len(builds)
    require(size in (2, 3), "Expected two or three builds")
    orders = set(permutations(builds))
    cycle = size * len(orders)
    require(len(records) % cycle == 0, "Incomplete rotation")
    for start in range(0, len(records), cycle):
        actual = {tuple(row["build"] for row in records[i:i+size])
                  for i in range(start, start+cycle, size)}
        require(actual == orders, "Missing or repeated order")


def verify_series(name, records, evidence):
    """Tie each published scene to its own save, controls and command."""
    verify_schedule(records)
    expected = {"v8", "v9"}
    if name == "simulation-year.tsv":
        expected.add("stock")
    require({r["build"] for r in records} == expected, "Incorrect comparison")
    scene = SCENES[name]
    require(all(r["scene"] == scene for r in records), "Incorrect scene")
    if name == "simulation-early.tsv":
        digest = evidence["opening"]["input_sha256"]
    elif name == "simulation-late.tsv":
        digest = evidence["reload"]["candidate_reads_stock"]["input_sha256"]
    else:
        digest = evidence["manual_save_sha256"]
    for row in records:
        require(row["input_sha256"] == digest, "Unexpected campaign")
        require(row["run"].strip(), "Missing process name")
        choices = row["event_choices"]
        require(choices == "" if scene == "play" else choices.isdecimal(),
                "Invalid event count")


def summarize(records, evidence):
    require(records, "No measurements")
    scene = records[0]["scene"]
    columns = COLUMNS[scene]
    save = records[0]["input_sha256"]
    if scene != "sim":
        require(save == evidence["manual_save_sha256"], "Unexpected save")
    images = {"stock": evidence["original"], "v8": V8, "v9": evidence["sha256"]}
    require(len(set(images.values())) == 3, "Duplicate image identity")
    versions = {row["build"] for row in records}
    require({"v8", "v9"} <= versions <= images.keys(), "Missing comparison or unknown image")
    width = len(versions)
    require(len(records) % width == 0, "Partial round")
    seen = set()
    trials = {v: [] for v in versions}
    for i, row in enumerate(records):
        key = row["build"]
        require(row["scene"] == scene and row["input_sha256"] == save, "Mixed trials")
        require(row["image_sha256"] == images[key], "Image mismatch")
        require(row["run"] not in seen, "Repeated process")
        seen.add(row["run"])
        require(int(row["end_tick"]) == (6 if scene == "play" else 0), "Inconsistent end tick")
        require(int(row["round"]) == i // width + 1 == len(trials[key]) + 1, "Unbalanced round")
        require(int(row["position"]) == i % width + 1, "Incorrect trial order")
        values = {k: float(row[k]) for k in columns}
        require(all(isfinite(x) and x > 0 for x in values.values()), "Non-positive duration")
        trials[key].append(values)
    stats = {}
    for label in columns:
        series = {v: [t[label] for t in trials[v]] for v in sorted(versions)}
        result = {
            "median": {v: median(times) for v, times in series.items()},
            "range": {v: [min(times), max(times)] for v, times in series.items()},
            "comparison": {},
        }
        for prior in ("stock", "v8"):
            if prior not in series:
                continue
            base, current = result["median"][prior], result["median"]["v9"]
            pairs = list(zip(series[prior], series["v9"], strict=True))
            gains = [(a / b - 1) * 100 for a, b in pairs]
            result["comparison"][prior] = {
                "time_reduction_pct": (1 - current / base) * 100,
                "throughput_gain_pct": (base / current - 1) * 100,
                "paired_gain_pct": gains,
                "median_paired_gain_pct": median(gains),
                "median_paired_interval_pct": paired_interval(gains),
                "faster_rounds": sum(a > b for a, b in pairs),
                "at_least_five_pct": sum(a >= b * 1.05 for a, b in pairs),
                "rounds": len(pairs),
            }
        stats[label] = result
    return stats


def combine_pairs(first, second, evidence, *, direct=None):
    """Keep the order within a round. The optional sensitivity check pools only one_year."""
    groups = [(first, "year"), (second, "year")]
    if direct is not None:
        groups.append((direct, "sim"))
    rows = []
    seen = set()
    for group, scene in groups:
        require(group and group[0]["scene"] == scene, "Unexpected trial type")
        summarize(group, evidence)
        verify_schedule(group)
        builds = {"stock", "v8", "v9"} if group is first else {"v8", "v9"}
        require({r["build"] for r in group} == builds, "Unexpected comparison builds")
        require(group[0]["input_sha256"] == evidence["manual_save_sha256"], "Unexpected save")
        require(seen.isdisjoint(r["run"] for r in group), "Reused a launch across series")
        seen.update(r["run"] for r in group)
        rows.extend(r for r in group if r["build"] != "stock")
    # Direct launches have no paused selection measurements. Preserve the two
    # protocols as separate primary outputs and pool just the logged duration.
    scene = "year" if direct is None else "sim"
    pairs = [dict(row, scene=scene, round=i//2+1, position=i%2+1) for i, row in enumerate(rows)]
    return summarize(pairs, evidence)


def year_chart(records, stats):
    """Show every process on the same time axis, including the slower runs."""
    labels = (("stock", "Original", "#54667e"),
              ("v8", "Aya v8", "#4269ba"), ("v9", "Aya v9", "#007d66"))
    series = {v: [float(row["year_s"]) for row in records if row["build"] == v]
              for v, _, _ in labels}
    values = [t for seq in series.values() for t in seq]
    left, right = floor(min(values) - 0.5), ceil(max(values) + 0.5)
    n = len(series["v9"])
    require(n > 0 and all(len(seq) == n for seq in series.values()), "Expected three builds")

    def x(seconds):
        return 155 + (seconds-left) / (right-left) * 595

    items = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="920" height="363" '
        'viewBox="0 0 920 363" role="img" aria-labelledby="title desc">',
        '<title id="title">Time to simulate one year in Stellaris 4.6.2</title>',
        f'<desc id="desc">2310.03.25. Each build ran {n} times. '
        + ", ".join(f"{name} median {median(series[v]):.4f} seconds" for v,name,_ in labels)
        + '.</desc>',
        '<rect width="920" height="363" rx="14" fill="#f7f9fc"/>',
        '<g font-family="system-ui,sans-serif" fill="#182836">',
        '<text x="30" y="39" font-size="23" font-weight="650">One year of simulation</text>',
        f'<text x="30" y="67" font-size="15">2310.03.25 · Normal AI · {n} launches per build · '
        'Each dot is one run</text>',
        '<text x="887" y="39" text-anchor="end" font-size="15">Seconds · Lower is faster</text>',
        '<text x="887" y="94" text-anchor="end" font-size="14" fill="#536579">Median</text>',
    ]
    step = max(1, ceil((right-left)/9))
    for t in range(left, right+1, step):
        pos = x(t)
        items += [
            f'<path d="M{pos:.2f} 100v205" stroke="#d6deea"/>',
            f'<text x="{pos:.2f}" y="334" font-size="15" text-anchor="middle">{t}</text>',
        ]
    for i, (build, name, color) in enumerate(labels):
        y = 129 + i * 73
        seq = series[build]
        mid = stats["year_s"]["median"][build]
        items += [
            f'<text x="30" y="{y+6}" font-size="18" font-weight="620" fill="{color}">{name}</text>',
            f'<text x="887" y="{y+6}" text-anchor="end" font-size="18" '
            f'font-weight="620" fill="{color}">{mid:.4f} s</text>',
            f'<path stroke="{color}" stroke-width="2" d="M{x(min(seq)):.2f} {y}H{x(max(seq)):.2f}"/>',
            f'<path stroke="{color}" stroke-width="3" d="M{x(mid):.2f} {y-26}v52"/>',
        ]
        for j, val in enumerate(seq):
            height = y + (j-(n-1)/2) * min(7, 43/max(1,n-1))
            items.append(f'<circle cx="{x(val):.2f}" cy="{height:.2f}" r="3.9" '
                         f'fill="{color}" stroke="#fff" stroke-width="0.8">'
                         f'<title>{name} · {j+1} · {val:.3f} s</title></circle>')
    return "\n".join([*items, "</g>", "</svg>", ""])


def gains_chart(reports):
    """Show the paired gains as well as the ratio of the two time medians."""
    rows = [
        ("2200 · One year", reports["simulation-early.tsv"]["year_s"]),
        ("2310 · After clearing", reports["year_v8_all_pairs"]["year_s"]),
        ("2310 · Direct year", reports["simulation-direct.tsv"]["year_s"]),
        ("2320 · One year", reports["simulation-late.tsv"]["year_s"]),
        ("2310 · 30 days selected", reports["simulation-play.tsv"]["days30_s"]),
    ]
    comparisons = [(name, r["comparison"]["v8"]) for name, r in rows]
    data = [g for _, c in comparisons
            for g in [c["throughput_gain_pct"], *c["paired_gain_pct"]]]
    step = max(1, ceil((max(5, *data) - min(0, *data)) / 9))
    low = floor(min(0, *data) / step) * step
    high = ceil(max(5, *data) / step) * step

    def x(gain):
        return 259 + 494 * (gain - low) / (high - low)

    items = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="920" height="474" '
        'viewBox="0 0 920 474" role="img" aria-labelledby="title desc">',
        '<title id="title">Simulation speed relative to Aya v8</title>',
        '<desc id="desc">' + ", ".join(
            f'{name} {c["throughput_gain_pct"]:+.2f}%' for name, c in comparisons) + '</desc>',
        '<rect width="920" height="474" rx="14" fill="#f7f9fc"/>',
        '<g font-family="system-ui,sans-serif" fill="#182836">',
        '<text x="30" y="39" font-size="23" font-weight="650">Speed gain over Aya v8</text>',
        '<text x="887" y="39" text-anchor="end" font-size="15">Higher is faster</text>',
        '<text x="30" y="68" font-size="15">One dot per pair · Vertical mark from median '
        'times · Dashed line at 5%</text>',
    ]
    for gain in range(low, high+1, step):
        pos = x(gain)
        color = "#75869b" if gain == 0 else "#d6deea"
        items += [
            f'<path d="M{pos:.2f} 91v329" stroke="{color}"/>',
            f'<text x="{pos:.2f}" y="449" text-anchor="middle" font-size="14">{gain}%</text>',
        ]
    items.append(f'<path d="M{x(5):.2f} 91v329" stroke="#a35d10" stroke-width="2" '
                 'stroke-dasharray="5 4"/>')
    for i, (name, comparison) in enumerate(comparisons):
        y = 124 + 66*i
        gains = comparison["paired_gain_pct"]
        speed = comparison["throughput_gain_pct"]
        color = "#007964" if speed >= 0 else "#a0423c"
        items += [
            f'<text x="30" y="{y+5}" font-size="17" font-weight="600">{name}</text>',
            f'<text x="887" y="{y+6}" text-anchor="end" fill="{color}" '
            f'font-size="18" font-weight="650">{speed:+.2f}%</text>',
            f'<path d="M{x(speed):.2f} {y-24}v48" stroke="{color}" stroke-width="4"/>',
        ]
        for j, gain in enumerate(gains):
            height = y + (j-(len(gains)-1)/2) * min(8, 43/max(1, len(gains)-1))
            items.append(f'<circle cx="{x(gain):.2f}" cy="{height:.2f}" r="4.25" '
                         f'fill="#4269ba" stroke="#fff" stroke-width="1">'
                         f'<title>{name} · Pair {j+1} · {gain:+.2f}%</title></circle>')
    return "\n".join([*items, "</g>", "</svg>", ""])


def chart(name, expected, write):
    path = HERE / name
    if write:
        path.write_text(expected, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == expected, f"{name} differs from the data")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--write-chart", action="store_true", help="Regenerate benchmark figures")
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()
    evidence = json.loads((HERE.parent / "evidence/linux.json").read_text())
    reports = {}
    series = {}
    seen = set()
    paths = args.files or [HERE / name for name in SCENES]
    require(all(path.is_file() for path in paths), "Missing measurement table")
    for path in paths:
        with path.open(newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        require(path.name not in series, "Repeated file name")
        series[path.name] = rows
        reports[path.name] = summarize(rows, evidence)
        if path.name in SCENES:
            verify_series(path.name, rows, evidence)
        require(seen.isdisjoint(r["run"] for r in rows), "Repeated process across trials")
        seen.update(r["run"] for r in rows)
        if path.resolve() == HERE / "simulation-year.tsv":
            chart("simulation-year.svg", year_chart(rows, reports[path.name]), args.write_chart)
    if {"simulation-year.tsv", "simulation-repeat.tsv"} <= series.keys():
        reports["year_v8_all_pairs"] = combine_pairs(
            series["simulation-year.tsv"], series["simulation-repeat.tsv"], evidence)
        if "simulation-direct.tsv" in series:
            reports["all_2310_commands"] = combine_pairs(
                series["simulation-year.tsv"], series["simulation-repeat.tsv"], evidence,
                direct=series["simulation-direct.tsv"])
    if SCENES.keys() <= series.keys() and all(path.resolve().parent == HERE for path in paths):
        chart("simulation-gains.svg", gains_chart(reports), args.write_chart)
    require(reports, "Missing measurement files")
    if args.json:
        print(json.dumps(reports, indent=2))
        return
    for source, stats in reports.items():
        print(source)
        for label, data in stats.items():
            for prior, c in data["comparison"].items():
                m = data["median"]
                print(f"  {label:<17} {prior:>5} {m[prior]:9.4f}   v9 {m['v9']:9.4f}   "
                      f"time saved {c['time_reduction_pct']:+6.2f}%   "
                      f"throughput {c['throughput_gain_pct']:+6.2f}%   "
                      f"wins {c['faster_rounds']}/{c['rounds']}")
                if label in ('year_s','days30_s'):
                    band = c['median_paired_interval_pct']
                    note = (f"  {band['coverage']:.2%} interval "
                            f"[{band['low']:+.2f}%, {band['high']:+.2f}%]" if band else "")
                    print(f"    paired median {c['median_paired_gain_pct']:+.2f}%{note}   "
                          f">=5% in {c['at_least_five_pct']}/{c['rounds']}")


if __name__ == "__main__":
    main()
