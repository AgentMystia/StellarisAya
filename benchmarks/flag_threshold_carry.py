"""Time CB against LC and the original country predicate in matched processes."""
from argparse import ArgumentParser
from collections import Counter
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_threshold_carry as proof
from verification.root_flow import require
from . import flag_threshold as first, flag_remainder as runner


ROOT = first.ROOT
PLAN = first.PLAN.with_name("flag-threshold-carry-plan.zh-CN.md")
REFERENCE = first.PLAN.with_name("flag-threshold.json")
RESULT = first.PLAN.with_name("flag-threshold-carry.json")
KEYS = first.prior.BASE+("LC", "CB")
ORDERS = tuple(order for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],)
               for order in (row, row[::-1]))


def materials():
    earlier = json.loads(REFERENCE.read_bytes())
    first.validate(earlier)
    inputs = (PLAN, REFERENCE, proof.CERT, Path(proof.__file__), Path(__file__))
    return earlier, json.loads(proof.CERT.read_bytes()), {
        str(p.relative_to(PLAN.parents[1])): build.digest(p.read_bytes()) for p in inputs}


def validate(data):
    old, cert, inputs = materials()
    p = data["programs"]
    require(data["records"] == old["records"] and data["cpu"] == old["cpu"] == 31 and
            data["sources"] == inputs and tuple(p) == KEYS and
            all(p[k] == old["programs"][k] for k in KEYS[:-1]), "different baselines")
    require(p["CB"]["pieces"] == p["LC"]["pieces"] | dict(predicate=cert["predicate"])
            and p["CB"]["pieces"]["scan"] == cert["helper"]
            and cert["proof"]["queries"]["visible"]["status"] == "unsat"
            and cert["signals"]["output"] == json.loads(proof.first.CERT.read_bytes())["faults"]["output"]
            and cert["wrong"]["query"]["status"] == "sat", "unverified CB")
    for mode in ("test", "trial"):
        require(len({v[mode] for v in p.values()}) == 6 and
                all(len({v[mode+part] for v in p.values()}) == 1 for part in ("_code", "_data")),
                "different task code or data")
    return data["records"]


def prepare(root, index):
    earlier, cert, sources = materials()
    base = root/f"flag-threshold-{index}"
    dest = root/f"flag-threshold-carry-{index}"
    require(json.loads((base/"inputs.json").read_bytes()) == {k:v for k,v in earlier.items() if k!="runs"},
            "archived inputs")
    z8 = (root/f"flag-set{index}/Z8/stellaris").read_bytes()
    cb = proof.fixture(proof.first.fixture(z8, "LC"))
    require(build.digest(cb[proof.rem.START:proof.END]) == cert["predicate"], "wrong replacement")
    dest.mkdir(mode=0o700)
    programs = {}
    for k in KEYS:
        ref = k if k != "CB" else "LC"
        entry = programs[k] = deepcopy(earlier["programs"][ref])
        (dest/k).mkdir()
        for mode in ("test", "trial"):
            data = (base/ref/mode).read_bytes()
            require(build.digest(data) == entry[mode], "wrong source binary")
            if k == "CB":
                elf = ELFFile(BytesIO(data))
                start, end = proof.rem.START, proof.END
                off, = elf.address_offsets(start, end-start)
                require(build.digest(data[off:off+end-start]) == earlier["programs"]["LC"]["pieces"]["predicate"],
                        "LC input")
                data = data[:off]+cb[start:end]+data[off+end-start:]
                entry["pieces"]["predicate"] = cert["predicate"]
                entry[mode] = build.digest(data)
            file = dest/k/mode
            file.write_bytes(data)
            file.chmod(0o500)
        first.prior.driver.collect(dest/k/"test", entry["test"], earlier["records"], True)
    metadata = dict(sources=sources, cpu=earlier["cpu"], records=earlier["records"], programs=programs)
    validate(metadata)
    (dest/"inputs.json").write_text(json.dumps(metadata, indent=1)+"\n")
    print(dest, build.digest((dest/"inputs.json").read_bytes()))


def report(data):
    rows = runner.results(data)
    for baseline in ("O", "LC", "Z8", "R"):
        values = {k:entry["CB"][baseline] for k,entry in rows.items()}
        controls = {k:v for k,v in values.items() if k.startswith("control/")}
        print(baseline, Counter(v["direction"] for v in controls.values()), "warnings",
              sum(v["slow"] >= 11 for v in controls.values()))
        for name, value in values.items():
            if name.startswith("live/") or (baseline in ("O", "LC") and
                    (value["slow"] >= 11 or "/337/" in name or name.startswith("control/0/7/"))):
                print(name, value["direction"], value["slow"], round(value["median_pct"], 3))
    print(runner.summary(data)["eligible"])


def parameters():
    return patch.multiple(runner, KEYS=KEYS, ORDERS=ORDERS, BASE=KEYS[:-1], validate=validate,
                          proof=SimpleNamespace(LIMITS=("CB",)))


class CarryTrial(TestCase):
    def test_receipt(self):
        cert = json.loads(proof.CERT.read_bytes())
        self.assertEqual(cert["wrong"]["eax"], "0xffffff00")
        self.assertEqual(cert["exits"]["cases"], 20510)
        for label, row in cert["observations"].items():
            _, lc, cb = row["instructions"]
            self.assertEqual(lc-cb, int(label.endswith("miss")))
            if label.endswith("first"):
                self.assertEqual(row["first_changes"], [hex(proof.first.EMPTY)])

    def test_processes(self):
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(runner.results(data)), 78)
            data["runs"][11]["group"] += 1
            with self.assertRaisesRegex(ValueError, "incomplete group"):
                runner.results(data)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("prepare", "time", "report"))
    cli.add_argument("--root", default=ROOT, type=Path)
    args = cli.parse_args()
    if args.action == "prepare":
        for i in (1, 2):
            prepare(args.root, i)
    else:
        with parameters():
            if args.action == "time":
                runner.measure(args.root/"flag-threshold-carry-1", args.root/"flag-threshold-carry-2")
            else:
                report(json.loads(RESULT.read_bytes()))
