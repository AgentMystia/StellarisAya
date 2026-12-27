"""Preserve the complete per-read and normal-path evidence for relocated inserts."""
from copy import deepcopy
import json
from unittest import TestCase
from benchmarks import insert_layout as study


class InsertLayout(TestCase):
    def test_data(self):
        proof=json.loads(study.PROOF.read_bytes())
        earlier=json.loads(study.PROOF.with_name("copy-parent.json").read_bytes())
        for name,items in proof["variants"].items():
            self.assertEqual(items["parent"],{k:earlier[k] for k in ("totals","trace")})
            self.assertEqual(items["instructions"],dict(K=31,T=41,B=72)[name])
            self.assertEqual(items["negatives"],{p.flag:16 for p in study.layout.PATHS[name]})
            controls=items["paired"]["counts"]
            self.assertEqual(controls["all_events"],27892)
            self.assertEqual(controls["red_zone"],38)
            self.assertEqual(controls["popped_slot"],38)
            self.assertEqual(controls["faults"],76)
            self.assertEqual(controls["callbacks"],608)
        self.assertEqual(len({v["paired"]["trace"] for v in proof["variants"].values()}),1)

    def test_native(self):
        data=json.loads(study.PLAN.with_name("insert-layout.json").read_bytes())
        rows,reports=study.summary(data)
        self.assertEqual(len(rows),204)
        self.assertEqual(len(data["runs"]),72)
        self.assertEqual(len({v["program"] for v in data["inputs"]["programs"].values()}),6)

        for name in study.LABELS:
            self.assertFalse(reports[name]["advances"])
            for ref in "OM":
                counts=reports[name]["summary"][ref]["counts"]
                self.assertNotIn("slower",counts)
                self.assertEqual(sum(counts.values()),204)
            self.assertLess(rows["100000/mixed/203"]["compare"][name+"/O"]["median_pct"],-4.)
            self.assertEqual(rows["100000/all/203"]["compare"][name+"/O"]["direction"],"mixed")
        for mode in ("truncated","source","result"):
            altered=deepcopy(data)
            if mode=="source":
                altered["materials"].clear()
            elif mode=="truncated":
                altered["runs"].pop()
            else:
                altered["runs"][-1]["rows"][7][5]^=1
            with self.assertRaises(ValueError):
                study.summary(altered)
