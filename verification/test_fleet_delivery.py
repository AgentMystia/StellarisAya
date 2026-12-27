from pathlib import Path
from unittest import TestCase
import json
from patcher import ORIGINAL,V25RA
from . import fleet_delivery as calls


class OrderClient(TestCase):
    def test_result_and_counter(self):
        data=json.loads((Path(__file__).resolve().parents[1]/"evidence/fleet-delivery.json").read_bytes())
        self.assertEqual((data["original"],data["product"]),(ORIGINAL,V25RA))
        self.assertEqual(data["per_product"],len(calls.COUNTERS)*17)
        for k,record in data["answers"].items():
            for label,v in record.items():
                self.assertEqual(v,calls.model(label,int(k),99 if label=="full" else 0))
        self.assertEqual(set(data["counters"]),set(calls.COUNTERS))

    def test_failure_can_consume_one(self):
        for reason in ("blocked","declined"):
            result=calls.model(reason,3,0)
            self.assertEqual(result["counter"],4)
            self.assertEqual(result["result"],calls.LIMIT)
            self.assertEqual(result["events"][-2:],["discard","client"])
        self.assertEqual(calls.model("full",3,99)["counter"],3)
        self.assertEqual(calls.model("accept",3,0)["result"],3)

    def test_rewrite_can_change_successful_number(self):
        ordinary=calls.model("accept",5,37)
        changed=calls.model("rewrite",5,37)
        self.assertEqual(changed["result"],4)
        self.assertEqual(ordinary["counter"],changed["counter"])
        self.assertEqual(ordinary["events"],changed["events"])
        sentinel=calls.model("rewrite",calls.LIMIT-1,98)
        self.assertEqual(sentinel["result"],calls.LIMIT)
        self.assertEqual(sentinel["queued"],99)
