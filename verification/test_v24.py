"""Verify product bindings, path costs and complete ordinary-entry histories."""
import copy
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL, composed, inplace
from . import register_paths, word_update


REPO=Path(__file__).resolve().parents[1]


def report(name):
    return json.loads((REPO/"evidence"/name).read_bytes())


class Arithmetic(unittest.TestCase):
    def test_combination(self):
        prev=None
        for role in ("k","e"):
            version="v24"+role
            full=report(f"proof-{version}.json")
            d=full["inventory"]
            expected=register_paths.KERNEL if role=="k" else register_paths.GROUPS
            self.assertEqual(set(d["fixed_intervals"]),set(expected))
            self.assertEqual(d["fixed_changed_bytes"],59 if role=="k" else 259)
            self.assertEqual(composed.sites(version),expected)
            self.assertEqual((d["parent"],d["size"]),(ORIGINAL,75410520))
            self.assertEqual(full["original"],ORIGINAL)
            actual=full["candidate"]
            self.assertEqual(actual,composed.IMAGES[version])
            self.assertEqual(actual,full["insert"]["candidate"])
            self.assertEqual("linear" in full,role=="e")
            for feature in ("context","grid","names","scans","release","dispatch"):
                self.assertNotIn(feature,full)
            words=full["words"]
            self.assertEqual(words["proof"],word_update.proof())
            self.assertEqual(words["shape"]["exit_padding"],8)
            self.assertEqual(set(words["negative"]),{"rotation","constant","stride"})
            model=full["registers"]
            self.assertEqual((model["original"],model["candidate"]),(ORIGINAL,actual))
            self.assertEqual(set(model["mutants"]),set(expected))
            for name,case in model["mutants"].items():
                _,a,b,*_=expected[name]
                self.assertIn(int(case["pc"],16),range(a,b))
                self.assertEqual(case["status"],"sat")
                self.assertEqual(case["delta"].bit_count(),1)
            for side in ("stock","final"):
                self.assertEqual(full["layout"][side]["frames"],147531)
                block=model["proofs"][side]
                self.assertEqual(set(block),set(expected))
                for name,record in block.items():
                    if name in inplace.ROOTS:
                        checks={"first_safe","initial","idiv"} | ({"div"} if side=="stock" else set())
                        self.assertEqual(set(record["paths"]),{"first"} | (checks-{"first_safe","initial"}))
                    else:
                        checks={"address"} if name in inplace.INSERT else {"rotate","successor"}
                    self.assertEqual(set(record["checks"]),checks)
                    for value in record["checks"].values():
                        self.assertEqual(value["status"],"unsat")
                        self.assertRegex(value["query"],r"^[a-f0-9]{64}$")
            self.assertEqual(model["kernel_saving"],register_paths.saving(model["proofs"]))
            if prev:
                for k,v in prev["inventory"]["fixed_intervals"].items():
                    self.assertEqual(v,d["fixed_intervals"][k])
                    for side in ("stock","final"):
                        self.assertEqual(model["proofs"][side][k],prev["registers"]["proofs"][side][k])
            prev=full

    def test_cost_is_per_exit(self):
        full=report("proof-v24k.json")["registers"]
        for field in ("instructions","bytes","jumps","multiplies"):
            values=copy.deepcopy(full["proofs"])
            for name in register_paths.KERNEL:
                edits=values["final"][name]["cost"]
                for cell in edits.values():
                    cell[field]+=100
                    with self.assertRaisesRegex(ValueError,"path cost"):
                        register_paths.saving(values)
                    cell[field]-=100

    def test_independent_histories(self):
        matrix=report("v24-control.json")
        prior=report("v23-control.json")
        for field in ("host","local","date","tick","settings","controllers","paused","script"):
            self.assertEqual(matrix["dlc"][field],prior["dlc"][field])
        for v in ("K","E"):
            trace=matrix[v]
            self.assertEqual(set(trace),set(prior["D"]))
            counters=0
            for date,row in trace.items():
                a,b=row["runs"]
                self.assertEqual(a,prior["D"][date]["runs"][0])
                self.assertEqual(row["images"],{ORIGINAL:"B",composed.IMAGES["v24"+v.lower()]:"C"})
                self.assertEqual(b["tag"],f"eq06s{date[:4]}{v}")
                self.assertEqual({k:z for k,z in b.items() if k not in ("role","tag")},
                                 {k:z for k,z in a.items() if k not in ("role","tag")})
                self.assertTrue(row["same_history"])
                p,=row["pairs"]
                self.assertTrue(p["observations_equal"])
                self.assertEqual(p["synchronous"],prior["D"][date]["pairs"][0]["synchronous"])
                if date.startswith("2310"):
                    self.assertEqual(row["trade_input"],prior["D"][date]["trade_input"])
                counters+=b["controller_records"]
            self.assertEqual(counters,932070)
