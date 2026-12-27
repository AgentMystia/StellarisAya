"""Require the exact unchanged A/B and J's C. Keep the old receipts replayable."""
from itertools import product
import json
import unittest

from benchmarks import root_dispatch as both, root_dispatch_c as trial
from .root_flow import LOOPS


class SingleDispatchTests(unittest.TestCase):
    def test_projection(self):
        g = json.loads(both.G.read_bytes())
        j = json.loads(both.PROOF.read_bytes())
        c = json.loads(trial.PROOF.read_bytes())
        self.assertEqual(c["candidate"],trial.IMAGES["dispatch"])
        self.assertEqual(c["parent"],g["candidate"])
        for field in ("proof","controls","cases","frames","signed","references"):
            self.assertEqual(c[field],g[field])
        self.assertEqual(c["layout"]["roots"],g["layout"]["roots"])
        self.assertEqual(c["faults"],j["faults"])
        self.assertEqual(c["faults"]["native"],g["faults"]["native"])
        self.assertEqual(c["faults"]["records_per_image"],342)
        self.assertEqual(c["vectors"],j["vectors"])
        for group in ("edges","dispatch"):
            self.assertEqual(c[group],{"root_c":j[group]["root_c"]})
        for site in LOOPS:
            expected = j if site=="root_c" else g
            for role,checks in c["registers"].items():
                self.assertEqual(checks[site],expected["registers"][role][site])
        for n,totals in c["traces"].items():
            self.assertEqual(totals,g["traces"][n][:2]+j["traces"][n][2:])

    def test_fresh_inputs(self):
        old,new = set(),set()
        for tag in trial.LEADS:
            old.update(x["values"] for x in both.cases(tag)[1].values())
            current = trial.cases(tag)[1]
            new.update(x["values"] for x in current.values())
            self.assertEqual(sum(x["size"] for x in current.values()),6212)
            self.assertFalse(any(x["excluded"] for x in current.values()))
            for key,wide in (("negative_min",33),("negative_zero",60)):
                self.assertEqual(current[key]["divisions"],{k:[0,208*wide] for k in trial.ROLES})
            for role in trial.ROLES[1:]:
                expected = {"low":(0,0),"negative":(528,429),"positive":(528,39)}
                self.assertEqual(tuple(current[key]["divisions"][role][1]
                                       for key in ("injection","injection2")),expected[tag])
        self.assertTrue(old.isdisjoint(new))
        self.assertEqual(len(new),31)
        self.assertCountEqual(((m,k) for m,k,_ in trial.ORDERS),list(product(trial.MAPS,trial.LEADS))*2)

    def test_archives_do_not_interchange(self):
        old = json.loads((both.HERE/"root_dispatch.json").read_bytes())
        new = json.loads((trial.HERE/"root_dispatch_c.json").read_bytes())
        with self.assertRaisesRegex(ValueError,"plan or proof"):
            trial.validate(old)
        with self.assertRaisesRegex(ValueError,"plan or proof"):
            both.validate(new)
        trial.validate(new)
        new["groups"]["negative"]["bases"]["dispatch"]["image"] = both.IMAGES["dispatch"]
        with self.assertRaisesRegex(ValueError,"images"):
            trial.validate(new)

    def test_tail_and_adverse_pairs(self):
        data = json.loads((trial.HERE/"root_dispatch_c.json").read_bytes())
        rows = trial.cells(data)
        for group in (trial.PRIMARY,trial.SECONDARY):
            for lead,count in zip(trial.LEADS,(40,0,32),strict=True):
                old = trial.window(rows,"guarded",lead,"c",group)
                self.assertEqual(sum(r["slow"] for r in old),count)
                for site in "abc":
                    new = trial.window(rows,"dispatch",lead,site,group)
                    self.assertFalse(any(r["slow"] for r in new))
        for role,total in (("stock",153),("v9",38)):
            directions = [item["direction"] for lead in trial.LEADS for item in
                          trial.comparisons(rows,lead,"dispatch",role).values()]
            self.assertEqual((len(directions),directions.count("faster"),directions.count("slower")),
                             (243,total,0))
        self.assertEqual({k:v[0] for k,v in trial.warnings(rows).items()},
                         {("low","stock","b/retrain"):12,("low","v9","b/eleven"):11,
                          ("low","v9","b/twentysix"):11,("negative","stock","b/mix"):11,
                          ("negative","v9","b/mix"):11,("negative","v9","b/upper"):11})


if __name__=="__main__":
    unittest.main()
