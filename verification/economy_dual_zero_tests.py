"""Static controls for Z/P and the separate signed-amount workload."""
from collections import Counter
import json
from unittest import TestCase

from benchmarks import economy_dual_zero as bench
from . import economy_dual_zero as z
from .economy_dual_tests import compare,signed


class EmptyRoute(TestCase):
    def test_archived_proof_and_signals(self):
        stored=json.loads(bench.PLAN.with_name("economy-dual-zero.json").read_bytes())
        proof=(bench.PLAN.parents[1]/"evidence/economy-dual-zero.json").read_bytes()
        self.assertEqual(bench.build.digest(proof),stored["plan"]["proof"])
        cert=json.loads(proof)
        for scratch in ("None","0","11"):
            observed=cert["signals"][scratch]
            for role in ("Z","P"):
                self.assertEqual(observed[role]["signals"],observed["O"]["signals"])

    def test_archived_timing_keeps_losses(self):
        stored=json.loads(bench.PLAN.with_name("economy-dual-zero.json").read_bytes())
        rows=bench.summarize(stored)
        for mode,site,role,wins,losses in (
            ("ordinary","category","Z",59,22), ("ordinary","category","P",56,25),
            ("ordinary","resource","Z",60,0), ("ordinary","resource","P",42,1),
            ("amounts","category","Z",54,48), ("amounts","category","P",50,89),
            ("amounts","resource","Z",1,29), ("amounts","resource","P",0,5),
        ):
            pairs=[r["pairs"][role+"/O"] for k,r in rows[mode].items() if k.startswith(site+"/")]
            self.assertEqual(len(pairs),len(bench.CASES[mode])//2)
            self.assertEqual(Counter(x["direction"] for x in pairs),
                             Counter(faster=wins,slower=losses,mixed=len(pairs)-wins-losses))

    def test_original_timing_rejection(self):
        trial=bench.old.summarize(json.loads(z.HISTORY.read_bytes()))
        for role in ("B8","B16"):
            affected=[k for k,row in trial.items() if row["pairs"][role+"/O"]["direction"]=="slower"]
            self.assertEqual(len(affected),7 if role=="B8" else 6)
            self.assertTrue(all(k.endswith("/0") for k in affected))

    def test_signed_and_unsigned_classification(self):
        for edge in (0,1,99999,100000,100001,(1<<32),1<<63,(1<<64)-1):
            for i in range(-512,513):
                amount=(edge+i)% (1<<64)
                x=signed(amount,64)
                cold=amount>=100001
                self.assertEqual(cold,x<0 or x>100000)
                if x<0:
                    self.assertEqual(compare(x,0,64),compare(amount,0,64))
                else:
                    self.assertEqual(100000 if cold else amount,min(x,100000))
        self.assertNotEqual(compare(99999,100001,64),compare(99999,100000,64))

    def test_work(self):
        self.assertEqual(len(set(bench.CASES["ordinary"])),416)
        self.assertEqual(len(set(bench.CASES["amounts"])),480)
        self.assertEqual(len(bench.BATCHES)*len(bench.ORDER)*len(bench.KEYS),64)
        for col in zip(*bench.ORDER,strict=True):
            self.assertEqual(Counter(col),dict.fromkeys(bench.KEYS,2))
        for dry in (True,False):
            for mode in bench.BATCHES:
                source=bench.driver(mode,dry)
                self.assertEqual("static const int64_t prices[]" in source,mode=="amounts")
                self.assertEqual("sys3(228, 3," in source,not dry)
                self.assertIn("for (int p = 0; p < 2; ++p)",source)
