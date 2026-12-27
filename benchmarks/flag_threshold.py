"""Rebuild two short WORD loops in the archived 78-series country fixture."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import build
from verification import flag_threshold as proof
from verification.root_flow import require
from . import flag_signed as prior, flag_remainder as reuse


ROOT = Path("../build/aya-equivalence")
PLAN = Path(__file__).with_name("flag-threshold-plan.zh-CN.md")
REFERENCE = PLAN.with_name("flag-signed.json")
KEYS = prior.BASE+tuple(proof.WIDTH)
ORDERS = tuple(order for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],)
               for order in (row, row[::-1]))


def materials():
    data = json.loads(REFERENCE.read_bytes())
    prior.validate(data)
    cert = json.loads(proof.CERT.read_bytes())
    files = (PLAN, REFERENCE, proof.CERT, Path(__file__), Path(proof.__file__), Path(prior.__file__),
             Path(reuse.__file__), Path(proof.rem.__file__), proof.rem.SOURCE)
    return data, cert, {f.name+"-"+f.parent.name: build.digest(f.read_bytes()) for f in files}


def compose(raw, blob, key, pieces):
    elf = ELFFile(BytesIO(raw))
    merged = bytearray(raw)
    for name, lo, hi in (("predicate", proof.rem.START, proof.END),
                         ("scan", proof.HELPER, proof.HELPER+proof.WIDTH[key])):
        off, = elf.address_offsets(lo, hi-lo)
        require(build.digest(raw[off:off+hi-lo]) == pieces[name], "source extent")
        merged[off:off+hi-lo] = blob[lo:hi]
    return bytes(merged)


def prepare(root, i):
    before, cert, inputs = materials()
    folder, source = root/f"flag-threshold-{i}", root/f"fs-{i}"
    require(json.loads((source/"inputs.json").read_bytes()) == {k:v for k,v in before.items() if k!="runs"},
            "changed archived input")
    folder.mkdir(mode=0o700)
    z8 = (root/f"flag-set{i}/Z8/stellaris").read_bytes()
    programs = {}
    for k in KEYS:
        base = proof.BASE.get(k, k)
        row = before["programs"][base]
        entry = programs[k] = dict(row)
        (folder/k).mkdir()
        if k in proof.WIDTH:
            trial = proof.fixture(z8, k)
            parts = prior.parent.slices(z8, "Z8")
            parts["get_table"] = (prior.parent.GET, trial[prior.parent.GET:proof.END], 5)
            parts["scan"] = (proof.HELPER, trial[proof.HELPER:proof.HELPER+proof.WIDTH[k]], 5)
        for name in ("trial", "test"):
            raw = (source/base/name).read_bytes()
            require(build.digest(raw) == row[name], "archived program")
            if k in proof.WIDTH:
                raw = compose(raw, trial, k, row["pieces"])
                entry["pieces"] = prior.parent.linked(raw, parts, k)
            dest = folder/k/name
            dest.write_bytes(raw)
            dest.chmod(0o500)
            entry[name] = build.digest(raw)
        prior.driver.collect(folder/k/"test", entry["test"], before["records"], True)
    data = dict(sources=inputs, programs=programs, cpu=before["cpu"], records=before["records"])
    validate(data)
    (folder/"inputs.json").write_text(json.dumps(data, indent=1)+"\n")
    print(folder, build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    before, cert, sources = materials()
    images = data["programs"]
    require(data["sources"] == sources and data["records"] == before["records"] and data["cpu"] == 31 and
            tuple(images) == KEYS and all(images[k] == before["programs"][k] for k in prior.BASE), "sources")
    for k in proof.WIDTH:
        item = cert["variants"][k]
        require(images[k]["pieces"] == images["Z8"]["pieces"] | dict(predicate=item["predicate"],scan=item["helper"])
                and item["signals"]["output"] == cert["faults"]["output"] and cert["faults"]["count"] == 10720
                and item["proof"]["queries"]["visible"]["status"] == "unsat" and item["exits"]["cases"] == 20510,
                "unverified candidate")
    return data["records"]


def run(action, root, report):
    if action == "prepare":
        for i in (1, 2):
            prepare(root, i)
        return
    with patch.multiple(reuse, KEYS=KEYS, ORDERS=ORDERS, validate=validate, proof=type("Keys", (), dict(LIMITS=proof.WIDTH))):
        if action == "time":
            reuse.measure(root/"flag-threshold-1", root/"flag-threshold-2")
        else:
            data = json.loads(report.read_bytes())
            print(json.dumps(reuse.summary(data), indent=1))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("prepare", "time", "report"))
    cli.add_argument("--root", type=Path, default=ROOT)
    cli.add_argument("--report", type=Path, default=PLAN.with_name("flag-threshold.json"))
    args = cli.parse_args()
    run(args.action, args.root, args.report)
