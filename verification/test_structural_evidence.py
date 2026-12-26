"""Cross-check the structural evidence without a game or player files."""
from pathlib import Path
import json
import unittest

from patcher import ORIGINAL, RELEASE


def read(name):
    path = Path(__file__).resolve().parents[1]/"evidence"/(name+".json")
    return json.loads(path.read_text())


class StructuralEvidence(unittest.TestCase):
    def test_full_continuations(self):
        report = read("postcall")
        for role,digest in (("stock",ORIGINAL),("release",RELEASE)):
            item = report[role]
            self.assertEqual(item["sha256"],digest)
            self.assertEqual(item["continuations"],70)
            self.assertEqual(item["arbitrary"]["returns"],22)
            self.assertEqual(item["virtual_calls"],30)
            self.assertEqual(sum(item["result_widths"].values()),56)

    def test_real_call_frames(self):
        for name in ("call-equivalence","observer-flow","retain-flow"):
            proof = read(name)
            self.assertEqual((proof["stock"],proof["release"]),(ORIGINAL,RELEASE))
        calls = read("call-equivalence")
        self.assertEqual(len(calls["frames"]),6)
        self.assertEqual(sum(len(f["landing_by_call"]) for f in calls["frames"].values()),40)
        self.assertEqual(calls["frames"]["0x124ae10"]["landing_by_call"]["0x124aeb5"],"0x124af47")
        self.assertEqual(read("retain-flow")["cleanup"],"0xa2b174")

    def test_marker_witness_and_controls(self):
        record = read("marker-visibility")
        remedy = read("marker-preservation")
        self.assertEqual((remedy["stock"],remedy["v9"]),(ORIGINAL,RELEASE))
        self.assertEqual(set(remedy["sites"]),{"mark_merge","mark_scale"})
        expected = {(row,scale,mode) for row in (597,598,599) for scale in (100000,200000)
                    for mode in ("pending","first_mark","already_clear","existing_key")}
        distinct = []
        for row in record["cases"]:
            expected.remove((row["row"],row["scale"],row["mode"]))
            left,right = row["stock"],row["v9"]
            self.assertEqual(left["other_sha256"],right["other_sha256"])
            self.assertEqual(left["early"],right["early"])
            if row["mode"]=="pending":
                self.assertEqual(left["late"]["text"],"")
                self.assertEqual(right["late"]["text"],right["early"]["text"])
                self.assertTrue(right["late"]["text"])
                self.assertEqual(left["late"]["observed"],record["input"])
                self.assertEqual(right["late"]["observed"],left["late"]["after_clear"])
                distinct.append(dict(scale=row["scale"],row=row["row"]))
            else:
                self.assertEqual(left["late"],right["late"])
        self.assertFalse(expected)
        self.assertEqual(distinct,remedy["delayed_text_differences_in_v9"])
        for model in remedy["controls"].values():
            self.assertTrue(model["exact_same_schedule_as_stock"])
            self.assertEqual(model["pairs"],len(record["cases"]))

    def test_copy_ownership(self):
        report = read("append-alias")
        self.assertEqual(report["images"],[ORIGINAL,RELEASE])
        self.assertEqual(report["layout"]["inline"],[[32,48],[72,136]])
        self.assertEqual(report["scalar"]["merge"]["amount_after_bytes"],8)
        for case in report["scalar"].values():
            self.assertEqual(sum(case["native_stores"]),case["public_write_bytes"])
            self.assertEqual(sum(case["v9_stores"]),case["public_write_bytes"])
        negative = report["negative_control"]
        self.assertTrue(negative["synthetic_invalid_ownership"])
        self.assertNotEqual(negative["original"],negative["grouped"])
