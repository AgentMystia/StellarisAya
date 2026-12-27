"""Keep handoff evidence tied to complete processes and one exact image."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from patcher import NAME_LENGTH, ORIGINAL, RELEASE, V20, V21B
from . import v21_evidence as proof

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT/"evidence"


def read(name):
    return json.loads((FILES/name).read_bytes())


class LocalValidation(unittest.TestCase):
    def test_coverage(self):
        receipt=read("proof-receipt-v21b.json")
        self.assertEqual((receipt["original"],receipt["candidate"],receipt["prior"]),(ORIGINAL,V21B,V20))
        reports={}
        self.assertEqual(set(receipt["evidence"]), {f"v21b-{p}.json" for p in proof.PARTS})
        for part in proof.PARTS:
            key = f"v21b-{part}.json"
            raw=(FILES/key).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(),receipt["evidence"][key])
            reports[part]=json.loads(raw)
        self.assertEqual(proof.inventory(reports), receipt["coverage"])
        for part in proof.PARTS:
            with self.assertRaisesRegex(ValueError, "incomplete"):
                proof.inventory({k:v for k,v in reports.items() if k!=part})
        mutations=receipt["coverage"]
        self.assertEqual(mutations["scalar_mutants"],144)
        self.assertEqual(mutations["dispatch_mutants"],7)
        self.assertEqual(len(reports["mutation"]["controls"]),13)

    def test_paused_dlc_probe(self):
        data=read("v21b-dlc-local.json")
        self.assertEqual(data["host"],data["local"])
        self.assertEqual(len(data["host"]["enabled"]),29)
        self.assertFalse(data["host"]["disabled"])
        self.assertEqual(set(data["host"]["unknown"]),set(data["unresolved_members"]))
        self.assertEqual(len(data["host"]["unknown"]),4)
        self.assertEqual({x["image"] for x in data["images"]},{ORIGINAL,RELEASE,V20,V21B,NAME_LENGTH})
        self.assertEqual(len({x["probe"] for x in data["images"]}),1)
        self.assertEqual(len({x["save"] for x in data["images"]}),1)

    def test_opening(self):
        row=read("v21b-opening.json")
        self.assertEqual(row["images"],{ORIGINAL:"B",V21B:"C"})
        self.assertEqual(row["mode"],"serialai")
        self.assertEqual(row["start"]["date"],"2200.01.01")
        pair,=row["pairs"]
        self.assertTrue(pair["observations_equal"])
        self.assertEqual(pair["synchronous"], dict(ticks=3600,global_changes=0,ai_changes=0,first=None))
        a,b=row["runs"]
        self.assertEqual([a["role"],b["role"]],["B","C"])
        self.assertNotEqual(a["tag"],b["tag"])
        self.assertEqual(a["autosaves"],2)
        self.assertEqual({k:v for k,v in a.items() if k not in ("tag","role")},
                         {k:v for k,v in b.items() if k not in ("tag","role")})

    def test_screen_pairing(self):
        screen=json.loads((ROOT/"benchmarks/v21b-screen.json").read_bytes())
        probe=read("v21b-dlc-local.json")
        self.assertEqual((screen["save"],screen["paused"],screen["objects"]),
                         (probe["images"][0]["save"],probe["paused"],65))
        runs=screen["runs"]
        self.assertEqual([r["label"] for r in runs],"A1 R1 C1 N1 N2 C2 R2 A2".split())
        rows={r["tag"]:r for r in runs}
        self.assertEqual(len(rows),8)
        for row in runs:
            self.assertEqual(row["image"], dict(A=ORIGINAL,R=RELEASE,C=V21B,N=NAME_LENGTH)[row["label"][0]])
        for name,record in screen["comparisons"].items():
            trial,base=name.split("/")
            for metric,entry in record.items():
                self.assertEqual(len(entry["pairs"]),2)
                for n,p in enumerate(entry["pairs"],1):
                    x,y=rows[p["baseline"]],rows[p["trial"]]
                    self.assertEqual([x["label"],y["label"]],[base+str(n),trial+str(n)])
                    self.assertEqual(p["times"],[x[metric],y[metric]])
                    self.assertAlmostEqual(p["change_pct"],100*(y[metric]/x[metric]-1))
                self.assertAlmostEqual(entry["median_change_pct"],
                                       sum(p["change_pct"] for p in entry["pairs"])/2)
