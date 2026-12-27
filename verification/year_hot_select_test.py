"""Cross-check the expanded input set and the two independent D8 subsets."""
from collections import Counter
import json
from pathlib import Path
import unittest

from benchmarks import year_hot as native,year_hot_select as trial
from . import year_hot_select as candidate


def load(name):
    return json.loads((candidate.HOME/name).read_bytes())


class Selected(unittest.TestCase):
    def test_inputs(self):
        sample = load("evidence/year-hot-lengths.json")
        head,tail = (sample["year"]["summary"][k] for k in ("5910880","59108cc"))
        observed = {head["upper"],head["p90"],head["maximum"],*head["main"]}
        observed.update(i for i in tail["main"] if i in (13,21,125))
        for site in sample["selection"]["ship"].values():
            observed.update(map(int,site["all"]))
        self.assertEqual(set(trial.NEW),observed)
        self.assertFalse(set(trial.NEW)&set(trial.PRIOR))
        self.assertEqual(len(trial.expected_keys()),315)
        self.assertLess(set(load("benchmarks/year-hot.json")["summary"]),trial.expected_keys())

    def test_programs(self):
        data = load("benchmarks/year-hot-select.json")
        roles = data["roles"]
        compare = load("benchmarks/year-hot-low.json")["roles"]
        self.assertEqual(set(roles),set(trial.ROLES))
        self.assertEqual({r["cases"] for r in roles.values()},{315})
        self.assertEqual({r["outputs"] for r in roles.values()},
                         {"5bb7d4204e8a73ed70bf908cfc0960fc0fced9e76f626d19c7ce7bbc06d34700"})
        for key in trial.ROLES[:3]:
            for field in ("image","regions"):
                self.assertEqual(roles[key][field],compare[key][field])
        for k,want in (("U",["combine"]),("V",["combine","ship_a"])):
            proof = load(f"evidence/year-hot-{k}.json")
            self.assertEqual(proof["candidate"],roles[k]["image"])
            self.assertEqual(proof["d8"],candidate.D8)
            self.assertEqual(proof["enabled"],want)
            self.assertEqual(set(proof["inactive"]),set(candidate.TARGETS)-set(want))
            self.assertEqual(set(proof["guards"]),set(want))
            self.assertEqual(proof["ship"],dict(calls=324,paired_data_events=23484))
            self.assertEqual(proof["merge"]["paired_data_events"],173950)
            self.assertEqual(roles[k]["faults"],7104)
            self.assertEqual(roles[k]["signals"],roles["O"]["signals"])
        self.assertEqual(roles["U"]["regions"]["0x1ca2ae0"],roles["M"]["regions"]["0x1ca2ae0"])
        self.assertNotEqual(roles["V"]["regions"]["0x1ca2ae0"],roles["M"]["regions"]["0x1ca2ae0"])

    def test_all_pairs(self):
        data = load("benchmarks/year-hot-select.json")
        self.assertEqual((data["work"],data["cpu"]),(131072,31))
        roles = list(trial.ROLES)
        orders = []
        for i in range(4):
            seq = roles[i:]+roles[:i]
            orders += [seq,seq[::-1]]
        groups = trial.expected_keys()
        self.assertEqual(set(data["summary"]),groups)
        for r,o in zip(data["records"],orders,strict=True):
            self.assertEqual(r["order"],o)
            self.assertEqual(set(r["ns"]),set(o))
            for p in r["ns"].values():
                self.assertEqual(set(p),groups)
                self.assertTrue(all(type(t) is int and t>0 for t in p.values()))
        counts = Counter()
        for key in groups:
            v = {k:[r["ns"][k][key] for r in data["records"]] for k in roles}
            for k in roles[3:]:
                for control in roles[:3]:
                    actual = native.paired(v[k],v[control])
                    self.assertEqual(actual,data["summary"][key][k][control])
                    counts[k,control,actual["direction"]] += 1
        for k,want in (("U",[1,2]),("V",[3,4])):
            self.assertEqual([counts[k,c,"slower"] for c in ("O","M")],want)


if __name__=="__main__":
    unittest.main()
