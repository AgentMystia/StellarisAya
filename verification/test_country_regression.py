from unittest import TestCase
from .change_scope import ROOT,sha
from .cloud_history import load
from . import country_regression as suite
from .stock_closure import ORIGINAL,PRODUCT


class QuickTests(TestCase):
    def test_sample_design_and_cold_clocks(self):
        rec=load("country-regression")
        for path in [
                suite.PLAN,ROOT/"verification/country_regression.py",
                ROOT/"verification/observed_calls.py",ROOT/"verification/observed_country.py",
                ROOT/"verification/change_scope.py",ROOT/"evidence/cloud-calls.json",
                ROOT/"evidence/cloud-v29cb.json",ROOT/"evidence/page-lifetime.json"]:
            self.assertEqual(rec["identities"][path.name],sha(path.read_bytes()))
        self.assertEqual(len(rec["runs"]),2)
        prev=0
        for sample in rec["runs"]:
            for name,code in [("control",0),("one",2)]:
                clock=sample[name]
                self.assertEqual(clock["exit"],code)
                self.assertGreater(clock["entry_ns"],prev)
                self.assertEqual(clock["stop_ns"]-clock["entry_ns"],clock["total_ns"])
                self.assertTrue(all(t>0 for t in clock["periods"].values()))
                self.assertLess(sum(clock["periods"].values()),clock["total_ns"])
                self.assertEqual(len(clock["readout"]),64)
                prev=clock["stop_ns"]
        c=rec["checked"]
        self.assertEqual((c["original"],c["base"]),(ORIGINAL,PRODUCT))
        self.assertEqual(c["cases"],c["real"]+len(list(suite.synthetic())))
        self.assertEqual(len(c["windows"]),6)
        self.assertEqual(c["real"],sum(s["kept"] for s in c["windows"].values()))
        for window,s in c["windows"].items():
            self.assertEqual(s["total"],512)
            self.assertGreaterEqual(s["eligible"],s["kept"])
            self.assertEqual(s["kept"],len(set(s["indices"].values())))
            self.assertTrue(all(0<=i<s["total"] for i in s["indices"].values()),window)
        controls=c["controls"]
        self.assertEqual(len(controls),7)
        for name in ("borrow","hit","empty","extra_read"):
            self.assertIn("stable",controls[name]["counterexamples"])
        for name in ("other_encoding","original_scan"):
            self.assertFalse(controls[name]["counterexamples"])
            self.assertEqual(sum(controls[name]["evaluated"].values()),c["cases"])
        failure=controls["product"]["counterexamples"]
        self.assertEqual(set(failure),{"revoked"})
        self.assertEqual(failure["revoked"]["pc"],load("page-lifetime")["first"]["block"]["fields"]["rip"])
