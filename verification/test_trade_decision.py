"""The direct comparison, the natural effect and both whole histories."""
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL,V24E
from . import trade_decision as model


BASE=Path(__file__).resolve().parents[1]/"evidence"


class TradeDecision(unittest.TestCase):
    def test_integer_model(self):
        for stamp in (0,1,2**31,2**32-1,2**33+1):
            for n in (1,19,20,21,100,2500,3500,2**31-1):
                for h in (20,100):
                    x=model.calculate(stamp,model.WORLD,model.OTHER,n,h)
                    shifted=model.calculate(stamp+2**32,model.WORLD,model.OTHER,n,h)
                    self.assertEqual(shifted,x)
                    self.assertLess(x["draw"],1<<31)
                    self.assertEqual(x["passed"],x["draw"]%n<h)
        for n in (0,-1,2**31):
            with self.assertRaises(ValueError):
                model.calculate(10,1,3,n,20)

    def test_gate_and_actions(self):
        trial=json.loads((BASE/"trade-window.json").read_bytes())
        self.assertEqual(trial["order"],["AO","EO","EN","AN","FO"])
        self.assertEqual((trial["first_order_difference"],trial["request_index"],trial["marker"]),(33,26,1028))
        phases=json.loads((BASE/"clock-observations.json").read_bytes())
        earlier=json.loads((BASE/"v24-control.json").read_bytes())["E"]["2310.03.25"]
        self.assertEqual(trial["sources"]["N"]["seconds"],phases["source"]["seconds"])
        self.assertEqual(trial["sources"]["O"]["seconds"],earlier["trade_input"]["seconds"])
        for case,run in trial["records"].items():
            original=case[0]!="E"
            fresh=case[1]=="N"
            self.assertEqual(run["image"],ORIGINAL if original else V24E)
            self.assertEqual(run["tag"],"eq09t"+case)
            self.assertTrue(run["matched"])
            self.assertEqual(run["history"],run["previous_history"])
            self.assertEqual(run["history"],phases["records"]["A"]["history"] if fresh else
                             earlier["runs"][0]["history"])
            self.assertEqual(run["repeated"],dict(first=None,global_changes=0,ai_changes=0,ticks=3594))
            self.assertEqual(run["counts"],[16877569,16877650+fresh])
            self.assertEqual(run["global_counts"],[650535078,650542500])
            self.assertEqual(run["year_count"],670338590 if fresh else 670358565)
            self.assertEqual(run["selected"]["passed"],fresh)
            self.assertEqual(run["selected"]["threshold"],20)
            self.assertEqual(run["selected"]["modulus"],3500)
            self.assertEqual((run["selected"]["source"],run["selected"]["target"]),(model.WORLD,model.OTHER))
            for which,x in run["offline"].items():
                self.assertEqual(x["draw"],model.random_event_fixture.word(x["counter"],0)&0x7fffffff)
                self.assertEqual(x["next_count"],(x["counter"]+1)&model.MASK)
                self.assertEqual(x["remainder"],x["draw"]%3500)
                self.assertEqual(x["passed"],x["remainder"]<20)
                self.assertEqual(x["remainder"],12 if which=="N" else 799)
            if case=="AO":
                self.assertFalse(run["window"]["complete"])
                self.assertIsNone(run["selected"]["remainder"])
                self.assertIsNone(run["window"]["actions"])
                self.assertIsNone(run["window"]["direct_advances"])
                continue
            self.assertEqual(run["selected"]["remainder"],run["offline"][case[1]]["remainder"])
            self.assertEqual(run["window"]["direct_advances"],1+fresh)
            actions=run["window"]["actions"]
            self.assertEqual([r["kind"] for r in actions],["0x3081","0x33ba"] if fresh else ["0x33ba"])
            self.assertTrue(all(r["available"] and r["target"]==model.OTHER for r in actions))
        for variant in "AE":
            ledger=trial["postcall"][variant]
            self.assertEqual((ledger["executions"],ledger["advance"],ledger["no_advance"]),(1024,1020,4))

    def test_first_difference(self):
        raw=json.loads((BASE/"trade-window.json").read_bytes())
        comparisons=raw["comparison"]
        self.assertEqual(len(comparisons),7)
        for name,r in comparisons.items():
            a,b=name.split("-")
            shared=a[1]==b[1]
            self.assertEqual(r["supplemental"],"FO" in (a,b))
            self.assertEqual(r["same_history"],shared)
            self.assertEqual(r["same_gate"],shared)
            self.assertEqual(r["same_events"],None if "AO" in (a,b) else shared)
            sync=r["synchronous"]
            self.assertEqual(sync["ticks"],3594)
            self.assertEqual(sync["ai_changes"],0 if shared else 2566)
            self.assertEqual(sync["global_changes"],0 if shared else 2295)
            if shared:
                self.assertEqual(r["first"],{})
            else:
                self.assertEqual(r["first"]["global"]["index"],1298)
                self.assertEqual(r["first"]["global"]["counts"],[652602810,652602816])
                self.assertEqual(r["first"]["controllers"]["index"],1028)
                self.assertEqual(sync["ai_changes"]+r["first"]["controllers"]["index"],sync["ticks"])
                self.assertEqual(set(r["first"]["controllers"]["changes"]),{str(model.WORLD)})
