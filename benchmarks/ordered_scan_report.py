"""Keep all eight process observations per image without private machine data."""
import argparse
import json
from pathlib import Path
from statistics import median

LENGTHS = {
    "category": (211, 212, 213, 337),
    "resource": (211, 212, 213, 337),
    "cap_de_fragment": (210, 238, 240, 256, 266, 270, 277, 283, 288, 336, 337),
}


def compact(path):
    data = json.loads((path / "results.json").read_bytes())
    records, images = data["records"], data["images"]
    cases, times = {}, {}
    for batch in records:
        if batch.keys() != images.keys():
            raise ValueError("missing image")
        for name, observations in batch.items():
            for key, row in observations.items():
                if cases.setdefault(key, row[:3]) != row[:3]:
                    raise ValueError(name, key, "input or outcome mismatch")
                times.setdefault(key, {}).setdefault(name, []).append(row[3])
    return dict(images=images, cpu=data["cpu"], order=[list(r) for r in records],
                cases=cases, ns=times)


def summarize(data):
    if len(data["order"]) != 8 or data["cases"].keys() != data["ns"].keys():
        raise ValueError("incomplete records")
    for key, timings in data["ns"].items():
        if timings.keys() != data["images"].keys() or any(
                len(values) != 8 or min(values) < 1 for values in timings.values()):
            raise ValueError(key, "incomplete timings")
    for name, lengths in LENGTHS.items():
        for distribution in ("miss", "first", "last", "mixed"):
            cases = [data["ns"][f"{name}/{distribution}/{length}"] for length in lengths]
            for image in data["images"]:
                ratios = []
                for case in cases:
                    baseline = case["v21b"]
                    if image == "v21b":
                        ratios.append(100 * (max(baseline) - min(baseline)) / median(baseline))
                    else:
                        ratios.append(median(round(100 * (v / b - 1), 3)
                                             for v, b in zip(case[image], baseline, strict=True)))
                label = "spread" if image == "v21b" else image
                print(name, distribution, label, f"{median(ratios):+.2f}%")
        key = f"{name}/miss/4"
        calls = data["cases"][key][0]
        baseline = data["ns"][key]["stock"]
        for image, values in data["ns"][key].items():
            diffs = [(after - before) / calls
                     for after, before in zip(values, baseline, strict=True)]
            change = [100 * (after / before - 1)
                      for after, before in zip(values, baseline, strict=True)]
            print(key, image, "vs stock", f"{median(change):+.2f}%", f"{median(diffs):+.3f} ns")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="private directory containing series1..3")
    args = parser.parse_args()
    if args.export:
        rows = {name: compact(args.export / name) for name in ("series1", "series2", "series3")}
        text = json.dumps(rows, separators=(",", ":"))
        for prefix in (*LENGTHS, "series", "images", "cases", "ns"):
            text = text.replace(',"' + prefix, ',\n"' + prefix)
        print(text)
    else:
        for name, data in json.loads(Path(__file__).with_suffix(".json").read_bytes()).items():
            print(name)
            summarize(data)
