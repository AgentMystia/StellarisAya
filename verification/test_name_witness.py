import json
from pathlib import Path
import unittest
from copy import deepcopy

from . import name_witness as proof
from benchmarks import name_witness as trial


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


class TestWitness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((EVIDENCE/"name-witness.json").read_bytes())
        cls.raw = (EVIDENCE/"name-witness-raw.jsonl").read_bytes()

    def test_contracts(self):
        receipt = self.summary
        meta = receipt["identity"]
        self.assertEqual(trial.parent.digest(trial.PLAN), meta["plan"])
        self.assertEqual(trial.parent.digest(Path(proof.__file__)), receipt["checker"])
        for file in (Path(trial.__file__), trial.INC, trial.entry.SOURCE, trial.native.SOURCE,
                     Path(trial.native.__file__), Path(trial.native.first.__file__)):
            self.assertEqual(trial.parent.digest(file), meta["sources"][file.name])
        self.assertEqual(trial.parent.digest(proof.EXTRA), receipt["verification"]["source"])
        self.assertEqual(trial.build.digest(trial.parent.blob(meta)), receipt["verification"]["parent"])
        self.assertEqual(meta["programs"]["A"]["image"], trial.ORIGINAL)
        self.assertEqual(meta["programs"]["J"]["image"], trial.entry.prior.PREVIOUS)
        for v in meta["programs"].values():
            self.assertEqual(v["common"], meta["programs"]["A"]["common"])
        self.assertEqual(meta["libc"], receipt["comparison"]["body"])

    def test_negative_examples(self):
        observed = self.summary["verification"]
        self.assertEqual(proof.counterexamples(observed), self.summary["cases"])
        for name, index, key, value in (("P",1,"faults",2), ("D",3,"rax",0x7fffffff)):
            altered = deepcopy(observed)
            altered[name]["controls"][index][key] = value
            with self.assertRaises((AssertionError, ValueError, RuntimeError)):
                proof.counterexamples(altered)

    def test_timing(self):
        rows = trial.summarize(self.raw)
        self.assertEqual(rows["raw"], self.summary["raw"])
        self.assertEqual(rows["decisions"], self.summary["decision"])
        self.assertTrue(all(not arm["timing_only"] for arm in rows["decisions"].values()))
        self.assertEqual(len(rows["groups"]), 20)
        self.assertLess(rows["groups"]["pages"]["pairs"]["AP"]["change"], -20)
        self.assertGreater(rows["groups"]["scattered"]["pairs"]["AP"]["change"], 0)

    def test_unmatched(self):
        rows = list(map(json.loads, self.raw.splitlines()))
        for bad in [rows[1:], [rows[0],*rows[:-1]], list(reversed(rows)),
                    [rows[0] | {"code": -11}, *rows[1:]],
                    [rows[0] | {"values": rows[0]["values"][:-1]}, *rows[1:]]]:
            with self.assertRaises((AssertionError, ValueError, RuntimeError)):
                trial.summarize(b"\n".join(json.dumps(v).encode() for v in bad))
