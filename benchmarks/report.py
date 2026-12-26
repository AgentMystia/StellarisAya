"""Recompute the original v8 medians from the per-process measurements."""

import argparse
import csv
import json
from math import isfinite
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
METRICS = (
    ("galaxy_idle_ms", "Galaxy, no selection"),
    ("drag", "Box selection, peak"),
    ("selected_ms", "Galaxy, paused"),
    ("selected_p95_ms", "Galaxy, paused, p95"),
    ("selected_p99_ms", "Galaxy, paused, p99"),
    ("single_fleet_ms", "System, one fleet"),
    ("system_idle_ms", "System, no selection"),
    ("system_selected_ms", "System, 51 fleets"),
    ("playing_selected_ms", "Galaxy, fastest"),
    ("playing_selected_p95_ms", "Galaxy, fastest, p95"),
    ("selected_30_days_s", "30 days, selected"),
    ("unselected_one_year_s", "one_year, no selection"),
)


def load():
    with (HERE / "measurements.tsv").open(encoding="utf-8", newline="") as f:
        records = list(csv.DictReader(f, delimiter="\t"))
    assert len(records) == 10 and all(
        len({r[run] for r in records}) == 10 for run in ("year_run", "play_run")
    )
    rows = {}
    for r in records:
        index = (r["version"], int(r["pair"]))
        assert index not in rows
        assert int(r["end_tick"]) == 6
        vals = {k: float(v) for k, v in r.items() if k.endswith(("_s", "_ms"))}
        assert all(isfinite(x) and x > 0 for x in vals.values())
        vals["drag"] = median(vals[f"drag_{j}_max_ms"] for j in (1, 2, 3))
        rows[index] = vals
    stats = {}
    for key, _ in METRICS:
        a, b = ([rows[group, i][key] for i in range(1, 6)] for group in ("original", "v8"))
        base, new = median(a), median(b)
        stats[key] = base, new, 100 * (1 - new / base), sum(x < y for x, y in zip(b, a))
    return stats


def chart(stats):
    parts = [
        """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 424" role="img" aria-labelledby="title desc">
<title id="title">StellarisAya frame intervals in milliseconds</title>
<desc id="desc">Median of five runs per build. Shorter bars indicate faster window updates.</desc>
<rect width="1000" height="424" fill="#0d1926" rx="14"/>
<g font-family="DejaVu Sans, sans-serif" fill="#e9f2fa">
<text x="34" y="49" font-size="26" font-weight="bold">Frame interval</text>
<text x="34" y="78" fill="#b6c5d5" font-size="16">Linux 4.6.2  /  median of five runs  /  lower is better</text>
<g font-size="16" font-weight="bold" text-anchor="end">
<text x="835" y="77" fill="#ffbf76">Original</text>
<text x="960" y="77" fill="#60dbcc">Aya</text>
</g>
<g stroke="#314255" stroke-width="1">"""
    ]
    for n in range(5):
        x = 284 + n * 100
        parts.append(f'<path d="M{x} 101 V366"/>')
    parts.append("</g>")
    for n in range(5):
        parts.append(
            f'<text x="{284 + 100 * n}" y="394" font-size="14" fill="#a5bbcf" text-anchor="middle">{n * 50} ms</text>'
        )
    for i, (label, key) in enumerate(
        [
            ("Galaxy · no selection", "galaxy_idle_ms"),
            ("Galaxy · 65 selected", "selected_ms"),
            ("System · 51 fleets", "system_selected_ms"),
            ("65 selected · fastest", "playing_selected_ms"),
        ]
    ):
        y = 129 + 70 * i
        parts.append(f'<text x="34" y="{y + 6}" font-size="19">{label}</text>')
        for j, (v, color) in enumerate(zip(stats[key][:2], ("#ffbf76", "#60dbcc"))):
            parts.append(
                f'<rect x="284" y="{y - 16 + j * 19}" width="{v * 2:.3f}" height="13" rx="2" fill="{color}"/>'
            )
            parts.append(
                f'<text x="{835 + 125 * j}" y="{y + 6}" font-size="19" font-weight="bold" text-anchor="end" fill="{color}">{v:.2f}</text>'
            )
    parts.append("</g></svg>")
    return "\n".join(parts) + "\n"


def main():
    if not __debug__:
        raise RuntimeError("Run without -O to enable consistency checks.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-chart", action="store_true")
    args = parser.parse_args()
    print("Historical v8 selection benchmark")
    stats = load()
    print(f"{'Scenario':<30} {'Unit':4} {'Stock':>8} {'Aya':>8} {'Saving':>9} {'Faster':>8}")
    for key, scenario in METRICS:
        a, b, saved, wins = stats[key]
        unit = "s" if key.endswith("_s") else "ms"
        print(f"{scenario:<30} {unit:4} {a:8.3f} {b:8.3f} {saved:8.2f}% {wins:6}/5")
    image = HERE / "frame-times.svg"
    if args.write_chart:
        image.write_text(chart(stats), encoding="utf-8")
    else:
        assert image.read_text(encoding="utf-8") == chart(stats), "Chart differs from the TSV"
    evidence = json.loads((HERE.parent / "evidence" / "linux-v8.json").read_text())
    dual = evidence["dual_execution"]
    counts = list(dual["site_counts"].values())
    assert len(counts) == 19 and all(a + b > 0 and failures == 0 for a, b, failures in counts)
    assert sum(a + b for a, b, _ in counts) == dual["checks"]
    assert len(evidence["ten_years"]["annual_saves"]) == 10
    print(f"{dual['checks']:,} site checks recorded across {len(counts)} sites.")


if __name__ == "__main__":
    main()
