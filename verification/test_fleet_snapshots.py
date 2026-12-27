from copy import deepcopy
from unittest import TestCase

from . import fleet_snapshots as fleet
from .cloud_history import load

SOURCE = b"\nfleet=\n{\n\t9=none\n\t10=\n\t{\n\t\torder_id=3\n\t\tcurrent_order=\n\t\t{\n\t\t\tfollow_order=\n\t\t\t{\n\t\t\t\torder_id=0\n\t\t\t}\n\t\t}\n\t}\n}\n"


class TestSnapshots(TestCase):
    def test_absent_empty_zero_different(self):
        a,meta = fleet.parse(SOURCE)
        self.assertEqual(meta["occupied"],1)
        self.assertEqual(fleet.target(a,9)["state"],"empty")
        self.assertEqual(fleet.target(a,2)["state"],"absent")
        self.assertEqual(fleet.target(a,10+(1<<24))["state"],"other")
        self.assertEqual(fleet.target(a,10)["current"][0],0)
        b,_ = fleet.parse(SOURCE.replace(b"\n\t\t\t\torder_id=0",b""))
        self.assertIsNone(fleet.target(b,10)["current"])
        self.assertEqual(fleet.compare(a,b)["counts"]["current"],1)
        b,_ = fleet.parse(SOURCE.replace(b"\t10=",b"\t16777226="))
        self.assertEqual(fleet.compare(a,b)["counts"],dict(generation=1,both_empty=1))

    def test_refuses_unparsed_field(self):
        for trial in (SOURCE+SOURCE,SOURCE.replace(b"\t10=",b"\t9="),
                      SOURCE.replace(b"order_id=0",b"order_id=none"),SOURCE.replace(b"\t9=none",b"\t9=?")):
            with self.assertRaises(ValueError):
                fleet.parse(trial)

    def test_archives(self):
        records=load("fleet-archives")
        pairs=load("cloud-v29cb")["pairs"]
        self.assertEqual(fleet.audit(records,pairs),10)
        opening=records["2320.03.25"]["frames"]
        self.assertEqual(opening["ayaend"]["differences"]["counts"]["next"],9)
        self.assertEqual([x["state"] for x in opening["ayaend"]["targets"]["3407"]],["other","other"])
        for k in ("ident","digest","coverage"):
            bad=deepcopy(records)
            q=bad["2320.03.25"]["frames"]["ayaend"]
            if k=="ident":
                q["targets"]["3407"][0]["state"]="exact"
            if k=="digest":
                q["archives"][1]["gamestate"]="0"*64
            if k=="coverage":
                q["differences"]["union"]-=1
            with self.assertRaises(ValueError):
                fleet.audit(bad,pairs)
