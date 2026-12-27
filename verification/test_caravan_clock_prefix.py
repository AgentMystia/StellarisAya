import unittest
from struct import pack
from tempfile import TemporaryDirectory
from pathlib import Path

from .caravan_clock_prefix import EVIDENCE,OUTPUT,decision,digest,load,read_requests


class ClockPrefix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=load(EVIDENCE/"caravan-clock-prefix.json")

    def test_receipt_binding(self):
        parent=load(OUTPUT)
        self.assertEqual(digest(parent),self.data["history"])
        clocks=load(EVIDENCE/"v28m-clock.json")
        for k,v in self.data["cohort"].items():
            self.assertIn(v["tag"],parent["original"])
            self.assertEqual(v["events"],parent["panel"][v["tag"]]["events"])
            self.assertEqual(v["request"][0],408)
            self.assertEqual(v["request"][2:],[16777225,167772230])
            if k=="Q":
                self.assertIsNone(v["observed_in_stock_replay"])
                self.assertEqual((v["first_shuffle"],v["missing_shuffle_values"]),(21148,21))
                self.assertNotIn("2310.09.23",v["events"])
                continue
            group=parent["inputs"]["groups"][k]
            self.assertEqual(v["tag"],group["source"])
            self.assertEqual(v["observed_in_stock_replay"],clocks["predicates"][k]["stock"]["tag"])
            for field in ("log","seconds","calls"):
                self.assertEqual(v[field],group[field])
            self.assertEqual(v["tick_prefix"],group["ticks"])

    def test_first_country_before_global_or_key(self):
        result=self.data["first"]
        self.assertEqual([result[k] for k in ("request","index","day","tick","source")],
                         [12,408,831725,4,16777225])
        self.assertEqual([n-result["before"] for n in result["after"]],[104,103])
        self.assertEqual(result["global_count"],645773651)
        self.assertEqual(result["first_global"],[618,831746,4,647395823,647395817])
        self.assertEqual(result["changed_request"],19)
        self.assertEqual(result["different_keys"],[[728,16777223,167772230],[708,16777225,167772230]])
        self.assertEqual([self.data["default_comparison"][tag]["first_incompatible"]
                          for tag in ("eq25dA","eq25dM")],[831930,831868])

    def test_parameters_matter(self):
        q=self.data["cohort"]["Q"]
        for k,v in self.data["cohort"].items():
            self.assertEqual(decision(v["request"],v["fields"]),v["outcome"])
            self.assertEqual(v["passed"],[12] if k=="Q" else [])
        outcomes=set()
        for trial in self.data["sensitivity"]:
            actual=decision(q["request"],trial["fields"])
            self.assertEqual(trial,dict(fields=trial["fields"],**actual))
            outcomes.add((trial["fields"][0],actual["remainder"],actual["passed"]))
        self.assertEqual(outcomes,{(4500,12,True),(3500,512,False),(2500,512,False)})

    def test_missing_input_on_boundary(self):
        with TemporaryDirectory() as base:
            home=Path(base)/"home"
            home.mkdir()
            binary=home/"seconds.bin"
            binary.write_bytes(pack("<q",10))
            text=home/"foreign.tsv"
            first=b"1 10 1 2\n"
            text.write_bytes(first+b"3594 shuffle\n")
            with self.assertRaises(ValueError):
                read_requests(home.parent)
            text.write_bytes(first+b"3595 shuffle\n")
            self.assertEqual(read_requests(home.parent)["missing_shuffle_values"],1)
            binary.write_bytes(pack("<q",11))
            with self.assertRaises(ValueError):
                read_requests(home.parent)
