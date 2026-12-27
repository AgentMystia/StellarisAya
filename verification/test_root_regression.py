from unittest import TestCase

from .cloud_history import load
from . import root_examples as examples
from . import root_regression as replay
from .change_scope import ROOT,sha
from .stock_closure import ORIGINAL,PRODUCT


class Boundaries(TestCase):
    def test_state_identity(self):
        def frame(pc,reg):
            gpr=[0]*18
            gpr[16]=replay.B+pc
            gpr[0]=reg
            return gpr,[0]*16,0x1f80
        spec=replay.SITES["a"]
        a=[0,2,"a",0,frame(spec[1],3),frame(spec[-1],4)]
        b=[1,7,"a",0,frame(spec[1],3),frame(spec[-1],4)]
        c=[1,8,"a",0,frame(spec[1],5),frame(spec[-1],4)]
        mapping,order=replay.index([a,b,c])
        self.assertEqual(len(mapping),2)
        self.assertNotEqual(order,replay.index([c,b,a])[1])
        b[-1][1][9]=6
        with self.assertRaisesRegex(ValueError,"contradictory"):
            replay.index([a,b])
        a[-2][0][16]+=1
        with self.assertRaisesRegex(ValueError,"invalid entry"):
            replay.index([a])

    def test_observed_entries(self):
        report=load("root-regression")
        for path in (examples.PLAN,ROOT/"verification/root_examples.py",
                     ROOT/"verification/root_regression.py",ROOT/"evidence/cloud-calls.json",
                     ROOT/"evidence/cloud-v29cb.json"):
            self.assertEqual(report["software"][path.name],sha(path.read_bytes()))
        rec=report["checked"]
        self.assertEqual(rec["pin"],report["prepared"]["pin"])
        self.assertEqual(len(rec["pin"]),64)
        source=load("cloud-calls")
        seen=set()
        first=0
        for row in report["windows"]:
            key=row["run"],row["first"]
            self.assertNotIn(key,seen)
            seen.add(key)
            orig,=[item for item in source["runs"][key[0]]["windows"] if item["start"]==key[1]]
            self.assertEqual(orig["kind"],"motion")
            self.assertEqual(orig["histories"],row["traces"])
            self.assertEqual(orig["ordered"],row["projections"])
            self.assertEqual(orig["observed"],row["calls"])
            self.assertEqual(row["start"],first)
            first=row["stop"]
            self.assertEqual(first-row["start"],row["calls"]*2)
        self.assertEqual((len(seen),first),(12,6144))
        data=rec["summary"]
        self.assertEqual(data["roots"],examples.SITES)
        self.assertEqual((data["inputs"],data["distinct"]),(6144,1965))
        self.assertEqual(data["stock"]["image"],ORIGINAL)
        self.assertEqual(data["product"]["image"],PRODUCT)
        self.assertEqual(data["stock"]["ran"],data["product"]["ran"])
        for tag in ("stock","product"):
            row=data[tag]
            self.assertTrue(row["complete"])
            self.assertIsNone(row["difference"])
            self.assertEqual(sum(row["ran"].values()),data["distinct"])
        ctrl=rec["controls"]
        self.assertEqual(ctrl["bad_output"]["fields"],["rax"])
        self.assertEqual(ctrl["terminal"]["difference"]["fields"],["rbx"])
        self.assertEqual(ctrl["shift"]["difference"]["fields"],["rax","rdx","rsi"])
        self.assertEqual(ctrl["outside"]["rejected"],"outside movement helpers")
        self.assertEqual(ctrl["history"],"untrusted private corpus")
        self.assertEqual(ctrl["load"]["rejected"],"unexpected data access")
        self.assertTrue(ctrl["same"]["complete"])
        self.assertFalse(ctrl["unseen"]["complete"])
        self.assertTrue(ctrl["unseen"]["unobserved"])
        self.assertEqual(len(report["times"]),2)
        previous=report["prep_clock"]["stop_ns"]
        for pair in report["times"]:
            for tag in ("controls","one"):
                t=pair[tag]
                self.assertGreater(t["entry_ns"],previous)
                self.assertEqual(t["elapsed_ns"],t["stop_ns"]-t["entry_ns"])
                self.assertLess(sum(t["detail"].values()),t["elapsed_ns"])
                previous=t["stop_ns"]
