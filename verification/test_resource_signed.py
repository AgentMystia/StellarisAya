"""Do not lose the carry difference on naive scalar re-entry."""
from pathlib import Path
import json
from unittest import TestCase
from copy import deepcopy

from patcher import ORIGINAL,build
from benchmarks import resource_signed as trial
from . import resource_signed as check


class SignedReentry(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((Path(__file__).resolve().parents[1]/"evidence/resource-signed.json").read_bytes())

    def test_full_word_and_step(self):
        d=self.data
        self.assertEqual(d["stock"],ORIGINAL)
        self.assertEqual(d["gate"],build.digest(check.selection()))
        self.assertEqual(d["tail"],build.digest(check.finish()))
        self.assertNotEqual(d["gate"],build.digest(check.selection(lost=True)))
        self.assertNotEqual(d["tail"],build.digest(check.finish(small=True)))
        self.assertEqual(set(d["checks"]),{"J8","J16"})
        for width in check.RECOVER:
            row=d["checks"]["J"+str(width)]
            self.assertEqual(row["origin"]["inherited"],width+3)
            self.assertEqual(row["origin"]["entered"]["zero"],["0xde1ad2"])
            self.assertEqual(row["history"],dict(failed=204,late=204,normal=627,publication=1047))
            self.assertEqual(row["negative"]["flags"],["0x612","0x613"])
            self.assertEqual(row["negative"]["faults"],["0xde1ae0","0x5910214"])
            self.assertEqual(row["mutation"]["status"],"sat")
            self.assertEqual(row["short"],d["checks"]["J8"]["short"])
            self.assertEqual(len(row["short"]),12)
            self.assertEqual({k for k,r in row["short"].items() if r["status"]=="sat"},
                             {"full_check_needed","arbitrary_reentry_fails"})
            self.assertEqual(set(row["tail"]),{"advance","tail_or_head","page_start","tail_bytes"})
            self.assertTrue(all(item["status"]=="unsat" for item in row["tail"].values()))

    def test_native_signals(self):
        d=self.data["native"]
        self.assertEqual(d["cases"],10800)
        self.assertEqual(d["cases"],len(list(check.fault_inputs())))
        self.assertEqual(d["original"]["image"],ORIGINAL)
        for name,expected in (("J8",912),("J16",1040)):
            parts=d["tests"][name]
            self.assertEqual(parts["corrected"]["data"],d["original"]["output"])
            self.assertEqual(parts["reference"]["output"],d["original"]["output"])
            self.assertEqual(parts["corrected"]["changed"],0)
            self.assertEqual(parts["naive"]["changed"],expected)
            self.assertEqual(parts["naive"]["example"],[34,0,65,0x202,"0x10212","0x10213"])

    def test_complete_tasks_and_warnings(self):
        data=json.loads((trial.ROOT/"benchmarks/resource-signed.json").read_bytes())
        rows=trial.results(data)
        summary=trial.summary(data)
        self.assertEqual((len(data["runs"]),len(rows)),(72,208))
        for key,n,warnings,slow in (("J8",43,52,2),("J16",39,56,1)):
            self.assertFalse(summary["eligible"][key])
            self.assertEqual(summary["all"][key+"/O"],
                             dict(faster=n,slower=slow,mixed=208-n-slow,warnings=warnings))
            self.assertEqual(summary["short"][key+"/O"]["warnings"],warnings)
            self.assertEqual(summary["seen"][key+"/O"],
                             dict(faster=13,slower=0,mixed=7,warnings=0))
            for length in trial.prior.HOT:
                self.assertEqual(rows[f"resource/miss/{length}"][key]["O"]["direction"],"faster")
            row=rows["resource/mixed/1"][key]["O"]
            self.assertEqual((row["slow"],row["direction"]),(12,"slower"))
            self.assertGreater(row["median_pct"],22)
        changed=deepcopy(data)
        changed["answers"][1][1]+=1
        with self.assertRaises(ValueError):
            trial.results(changed)
        changed=deepcopy(data)
        changed["runs"].pop()
        with self.assertRaises(ValueError):
            trial.results(changed)
