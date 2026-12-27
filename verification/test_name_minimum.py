"""Pin all operands, witnesses and co-located fixture inputs before measuring."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import name_minimum as trial
from patcher import ORIGINAL,angle_product
from . import name_minimum as check,name_min_sites as sites


class Minimum(TestCase):
    def test_obligations(self):
        r=json.loads(trial.CERT.read_bytes())
        bad={"no_copy","wrong_condition","wrong_source","resume_with_other_flags"}
        valid={"same_0x107620c","same_0x107620f","same_0x1076213","stock_minimum","stock_delta",
               "trial_minimum","trial_delta"}
        self.assertEqual(r["queries"].keys(),bad|valid)
        for k,row in r["queries"].items():
            self.assertEqual(row["status"],"sat" if k in bad else "unsat")
        self.assertEqual(r["bypass"],["guard bypass","0x10761cd"])
        for key,source in (("original",ORIGINAL),("v28m",angle_product.PRODUCT)):
            pair=r["images"][key]
            self.assertEqual(pair["source"],source)
            self.assertEqual(pair["input"],pair["output"])
            frame=pair["input"]["frames"]["0x1076110"]
            self.assertEqual((frame["instructions"],frame["direct"],frame["end"]),(154,34,"0x1076376"))
            self.assertIn("0x1076221",frame["calls"])
            self.assertEqual(pair["input"]["incoming"]["rel32"],0)
            self.assertEqual(pair["input"]["data"]["actual_rip_operands"],0)
        self.assertEqual(r["native"]["source"],trial.parent.digest(Path(check.__file__).with_suffix(".cpp")))
        self.assertEqual((r["native"]["inputs"],r["native"]["steps"]),(1179648,3538944))
        self.assertEqual(r["lookups"],9505)
        self.assertEqual(r["failed"],dict(slot=128,length=128,row_key=128,query_key=128))
        self.assertEqual(r["publications"],dict(cases=120,calls=192))
        self.assertEqual(r["steps"],dict(inputs=576,boundaries=1728,bad_restore=[1,2]))

    def test_patterns(self):
        def match(code):
            ops=list(sites.DIS.disasm(bytes.fromhex(code),0))
            return sites.match(ops)
        self.assertEqual(match("49 89 d7 49 29 ef 48 0f 47 d5"),("copy_sub",64,0))
        self.assertEqual(match("39 d1 0f 4f ca"),("cmp",32,0))
        self.assertIsNone(match("49 89 d7 49 29 ef 48 0f 47 d1"))
        self.assertIsNone(match("49 89 d7 49 29 ef 49 0f 47 d7"))
        self.assertIsNone(match("39 d1 48 0f 4f ca"))
        self.assertIsNone(match("39 d1 0f 4f 0a"))
        self.assertIsNone(match("39 d1 0f 4f c9"))
        r=json.loads(trial.CERT.with_name("name-min-sites.json").read_bytes())
        self.assertEqual(sum(r["form"].values()),r["matches"])
        self.assertEqual((r["decoded"],r["matches"],r["parents"]),(8637,4498,3037))
        self.assertEqual(r["ui"]["active"],dict(sequences=3,instructions=0,inside=147))
        self.assertEqual(r["ui"]["name_selection"],127)
        self.assertEqual(r["ui"]["main"],13737)
        self.assertEqual(r["source"],ORIGINAL)

    def test_order(self):
        self.assertEqual(len(trial.ORDER),16)
        for col in zip(*trial.ORDER,strict=True):
            self.assertEqual(Counter(col),dict(S=4,C=4,H=4,T=4))
        for i in range(0,16,2):
            self.assertEqual(trial.ORDER[i][::-1],trial.ORDER[i+1])
            self.assertEqual(trial.tasks(i)[::-1],trial.tasks(i+1))

    def test_complete_parent_runs(self):
        observed=json.loads((trial.PLAN.parent/"name-minimum.json").read_bytes())
        result=trial.summarize(observed)
        self.assertFalse(result["eligible"])
        self.assertEqual(observed["inputs"]["positions"],dict(SC=41489,HT=45585))
        for row in result["cases"].values():
            for pair in trial.PAIRS:
                self.assertEqual(row[pair]["direction"],"mixed")
                self.assertFalse(row[pair]["warning"])
        none=result["cases"]["none"]
        self.assertEqual([none[p]["slower"] for p in trial.PAIRS],[10,6])
        self.assertAlmostEqual(none["SC"]["change"],0.813,places=3)
        self.assertAlmostEqual(none["HT"]["change"],-1.420,places=3)
        scatter=result["cases"]["scattered"]
        self.assertLess(max(scatter["HT"]["changes"]),0)
        self.assertGreater(scatter["H"]["spread"],abs(scatter["HT"]["change"]))
        for field in (0,1,2,3,4):
            bad=deepcopy(observed)
            bad["runs"][0]["results"][0][field]=0 if field==4 else -1
            with self.assertRaisesRegex(ValueError,"unexpected task"):
                trial.summarize(bad)
        bad=deepcopy(observed)
        bad["runs"][1],bad["runs"][2]=bad["runs"][2],bad["runs"][1]
        with self.assertRaisesRegex(ValueError,"unexpected process"):
            trial.summarize(bad)
