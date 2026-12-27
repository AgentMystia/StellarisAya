"""The measured starts and the conditioning relation are independently checked."""
from copy import deepcopy
import json
import unittest

from benchmarks import clock_report as bench


def recorded():
    return json.loads((bench.HERE/"evidence/clock-observations.json").read_bytes())


class TimeIntervals(unittest.TestCase):
    def test_reconstruct(self):
        data=recorded()
        self.assertEqual(len({x["history"] for x in data["records"].values()}),1)
        cases=bench.report(data)
        for name,case in cases.items():
            first_by=dict(AB=38,AE=27,AS=7,BE=27,BS=7)[name]
            self.assertEqual(case["phases"]["first_deadline"],first_by)
            self.assertEqual(case["phases"]["must_diverge"],10**9)
            if name.startswith("A"):
                self.assertEqual(case["conditional"]["domain"],91689468)
                self.assertEqual(case["measured"]["domain"],1554)
                self.assertEqual(case["measured"]["first_deadline"],dict(AB=24,AE=26,AS=6)[name])
                self.assertEqual(case["measured"]["can_stay_equal"],0)
            else:
                self.assertEqual(case["conditional"]["domain"],0)
                self.assertIsNone(case["conditional"]["first_deadline"])
                self.assertNotIn("measured",case)

    def test_bad_history(self):
        raw=recorded()
        for field in ("tick","order","second","interval","shared","product","first"):
            changed=deepcopy(raw)
            a,b=changed["times"]["A"],changed["times"]["B"]
            if field=="tick":
                b["ticks"][0]+=1
            elif field=="order":
                b["windows"][0],b["windows"][1]=b["windows"][1],b["windows"][0]
            elif field=="second":
                b["seconds"][2]+=1
            elif field=="interval":
                changed["matches"]["AB"]["phases"]["domain"]-=1
            elif field=="shared":
                b["sha256"]=a["sha256"]
            elif field=="product":
                changed["records"]["E"]["image"]=bench.ORIGINAL
            elif field=="first":
                changed["matches"]["AB"]["ticks"]["first"]={"index":7}
            with self.subTest(field=field),self.assertRaises(ValueError):
                bench.report(changed)
