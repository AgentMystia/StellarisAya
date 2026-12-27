"""Check the independent rotations and sensitivity of the local timing rule."""
from collections import Counter
from copy import deepcopy
import unittest
import json

from benchmarks import scope_guard as bench


def synthetic():
    # Five synthetic comparisons with a fast median and one slower process in M.
    data=dict(original=bench.ORIGINAL,sources=bench.sources(),shared="O",
              files={key:key for key in bench.KEYS},answers=dict.fromkeys(bench.NAMES,0),runs=[])
    for index,keys in enumerate(bench.ORDER):
        for key in keys:
            duration=1000 if key=="O" else 800
            if key=="M" and index==0:
                duration=1300
            data["runs"].append(dict(round=index,version=key,ns=dict.fromkeys(bench.order(index),duration)))
    return data


class Layout(unittest.TestCase):
    def test_measured_order_and_tails(self):
        path=bench.ROOT/"benchmarks/scope-guard.json"
        data=json.loads(path.read_bytes())
        table=bench.summary(data)
        self.assertEqual(len(data["runs"]),72)
        self.assertEqual(data["answers"]["tag_last"],0xffffff01*bench.CALLS)
        self.assertEqual(data["answers"]["tag_one"],0xffffff00*bench.CALLS)
        self.assertEqual(data["answers"]["special_last"],0x11223301*bench.CALLS)
        for key,count in zip(bench.KEYS[1:],(2,1,4,5,2),strict=True):
            self.assertEqual({v[key]["direction"] for v in table.values()},{"mixed"})
            self.assertEqual(sum(v[key]["warning"] for v in table.values()),count)
        for key in ("I","M"):
            self.assertEqual(table["object/shuffled"][key]["slower"],12)
        for key in ("IL","ML"):
            self.assertEqual(table["tag_cached"][key]["slower"],12)
            self.assertEqual(table["four/lookup"][key]["slower"],0)

    def test_balanced(self):
        self.assertEqual(len(bench.NAMES),88)
        self.assertEqual(len(set(bench.NAMES)),88)
        self.assertEqual(len(bench.ORDER),12)
        self.assertEqual(len(set(bench.ORDER)),12)
        for i in range(0,12,2):
            self.assertEqual(bench.ORDER[i][::-1],bench.ORDER[i+1])
            self.assertEqual(bench.order(i)[::-1],bench.order(i+1))
        for column in zip(*bench.ORDER,strict=True):
            self.assertEqual(Counter(column),{k:2 for k in bench.KEYS})

    def test_reversal(self):
        table=bench.summary(synthetic())
        self.assertEqual(set(table),set(bench.NAMES))
        for row in table.values():
            self.assertEqual(row["M"]["direction"],"mixed")
            self.assertEqual(row["I"]["direction"],"faster")
            self.assertEqual(row["O"]["direction"],"mixed")
            self.assertGreater(row["M"]["worst_ns"],row["O"]["worst_ns"])
            self.assertEqual(row["M"]["slower"],1)

    def test_missing(self):
        basis=synthetic()
        for change in ("file","pair","trial","sample","case"):
            data=deepcopy(basis)
            if change=="file":
                data["files"]["I"]="O"
            if change=="pair":
                data["runs"][:2]=data["runs"][1::-1]
            if change=="trial":
                data["runs"].pop()
            if change=="sample":
                data["runs"][4]["ns"][bench.NAMES[0]]=0
            if change=="case":
                data["runs"][4]["ns"].pop(bench.NAMES[0])
            with self.assertRaises(ValueError):
                bench.summary(data)
