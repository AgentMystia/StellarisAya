"""Public-only regression tests, including a default-thread chain witness."""
from hashlib import sha256
import json
from unittest import TestCase

from .annual_counter_report import EVIDENCE,Model,Read,J,KIND,digest
from .annual_counter_path import Rejection


class Controls(TestCase):
    @classmethod
    def setUpClass(cls):
        raw=(EVIDENCE/"v29cb-annual-counter.json").read_bytes()
        cls.result=json.loads(raw)
        cls.digest=sha256(raw).hexdigest()

    def test_fixed_and_timed(self):
        self.assertEqual(self.digest,"8f9cf154980b8f2965eff60f05b60a3f8fc873f57d48dd75c68a825f366be879")
        self.assertEqual(self.result["product"],J.identity)
        old=json.loads((EVIDENCE/"v29cb-control.json").read_bytes())["J"]
        totals=[0]*3
        for date,trial in self.result["fixed"].items():
            a,j=old[date]["runs"]
            self.assertEqual(a["ticks_sha256"],j["ticks_sha256"])
            self.assertEqual(trial["ticks_sha256"],a["ticks_sha256"])
            self.assertEqual(trial["joint"]["minimum_peak_drop"],0)
            self.assertEqual(trial["asynchronous_only"]["actual_inside_including_initial"],trial["ticks"])
            totals[0]+=trial["ticks"]
            totals[1]+=trial["controllers"]
            totals[2]+=trial["joint"]["rows"]-trial["ticks"]
        self.assertEqual(totals,[14382,932070,25580])
        run=self.result["serial"]
        self.assertEqual(run["pairs"]["A1/J1/J2/A2"]["rows"],10665)
        self.assertTrue(all(x["identical_history"] and x["minimum_peak_drop"]==0 for x in run["pairs"].values()))
        self.assertEqual(run["with_saved_points"]["open"],3595)
        self.assertEqual(run["with_saved_points"]["widest"],[830743,2,142652779,142781150])
        self.assertEqual(self.result["v29cb_default_years_in_this_batch"],[])

    def test_default_label_separation_without_daily_gap(self):
        pair=self.result["worker_controls"]["v25g-2310"]["pairs"]["R2/A2"]
        self.assertEqual(pair["day_only"],dict(usable=359,largest=0,separate=0,first=None))
        self.assertEqual(pair["minimum_peak_drop"],4889)
        self.assertEqual(pair["first_incompatible_prefix_through_day"],831980)
        self.assertFalse(pair["identical_history"])
        # Each listed row belongs to a distinct sample. Supply only clocks
        # and counts compatible with the public chain, not the original log.
        d=832017
        older=[Read(d,t,668629061) for t in (0,2,4,4,5,5)]
        newer=[Read(d,t,668633950) for t in (4,4,4)]
        self.assertEqual(Model([older,newer],12*d,12*d+11).solve().drop,4889)
        self.assertEqual(pair["lower"]["chain"][5:7],
                         [["R2",3109,"counter",668629061],["A2",3153,"counter",668633950]])

    def test_compatibility_does_not_grant_a_match(self):
        pair=self.result["worker_controls"]["v28m-2200"]["pairs"]["A1/A2"]
        self.assertEqual(pair["minimum_peak_drop"],0)
        self.assertFalse(pair["identical_history"])
        self.assertEqual(pair["same_saved_counter_different_state"],["autosave_2200.07.01"])

    def test_public_chains_without_private_data(self):
        total=0
        for control in self.result["worker_controls"].values():
            for row in control["pairs"].values():
                if row["minimum_peak_drop"]==0:
                    continue
                proof=row["lower"]
                trace=proof["chain"]
                self.assertEqual(digest(trace),proof["sha256"])
                # A one-row stream per tag would destroy the evidence that the
                # fields came from distinct calls. Preserve actual row order.
                observed={}
                for tag,line,field,value in trace:
                    observed.setdefault((tag,line),[0,0,0])[KIND.index(field)]=value
                ids=sorted(observed)
                streams=[[Read(*observed[k]) for k in ids if k[0]==tag] for tag in row["streams"]]
                order=[k for tag in row["streams"] for k in ids if k[0]==tag]
                chain=tuple(3*order.index((tag,line))+KIND.index(field) for tag,line,field,_ in trace)
                # check_lower only reads the listed fields. Use generous clock bounds.
                model=Model(streams,0,12*1000000)
                cert=Rejection(proof["reason"],chain)
                model.check_lower(row["minimum_peak_drop"]-1,cert)
                with self.assertRaises(ValueError):
                    model.check_lower(row["minimum_peak_drop"],cert)
                total+=1
        self.assertEqual(total,6)
