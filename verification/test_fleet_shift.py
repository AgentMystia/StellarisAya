"""Keep the five complete trajectories and the missing fourth save distinguishable."""
from pathlib import Path
from unittest import TestCase
import json

from patcher import ORIGINAL,V25RA
from .fleet_sequence import at,advance


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"


def report():
    return json.loads((EVIDENCE/"fleet-shift.json").read_bytes())


class Reload(TestCase):
    def test_ingestion(self):
        data=report()
        self.assertTrue(data["complete_launch_predictions"])
        runs=data["runs"]
        self.assertEqual([v["tag"] for v in runs],["eq19rOL","eq19rRAL","eq19rRAH","eq19xOH","eq19xRAH"])
        self.assertEqual([v["identity"] for v in runs],[ORIGINAL,V25RA,V25RA,ORIGINAL,V25RA])
        self.assertEqual(len({r["loaded"] for r in runs}),1)
        self.assertEqual(len({r["joint"] for r in runs}),2)
        self.assertEqual(len({r["track"] for r in runs}),2)
        for j,r in enumerate(runs):
            self.assertEqual(r["source"],"L" if j<2 else "H")
            t=r["transition"]
            self.assertEqual(t["delta"],2629)
            self.assertEqual(t["different"],dict(count=[50475419,50478048]))
            self.assertFalse(t["lost"] or t["gained"])
            self.assertEqual({k:len(p) for k,p in t["changed"].items()},
                             dict(week=36,month=2,year=1,sync_count=18))
            self.assertEqual(t["loaded"],r["loaded"])
            self.assertTrue(r["as_expected"] and r["all_steps_predicted"])
            self.assertEqual((r["ticks"],r["controller_rows"],r["end"]["count"]),(3600,241810,78593319))

    def test_observed_assignments(self):
        data=report()
        expected=[11534,13001,13001,13001,13579]
        self.assertEqual([data["order_names"][str(k)] for k in expected],
                         ["orbit_planet_order"]+["return_fleet_order"]*3+["merge_fleet_order"])
        for r in data["runs"]:
            high=int(r["source"]=="H")
            x,y=(r["kept"][k] for k in ("268436558","117441763"))
            self.assertEqual((x["first"],x["last"],x["allocations"]),(0,3599,0))
            self.assertEqual([c["index"] for c in x["changes"]],[0,1500])
            self.assertEqual({c["counter"] for c in x["changes"]},{5+high})
            self.assertEqual([c["current"]["number"] for c in x["changes"]],[4+high,0xffffffff])
            self.assertEqual((y["first"],y["last"],y["allocations"]),(0,549,5))
            for stats in (x,y):
                self.assertEqual(stats["projection"]["mismatches"],[])
                self.assertEqual(stats["projection"]["bracketed"],stats["last"])
                self.assertFalse(stats["sentinel_returns"])
            self.assertEqual([k["step"] for k in r["calls"]],[300,324,394,464,534])
            self.assertEqual([k["order"]["type"] for k in r["calls"]],expected)
            for n,k in enumerate(r["calls"]):
                initial=3+2*high
                self.assertEqual(k["previous"],advance(initial,n))
                self.assertEqual((k["returned"],k["value"]),at(initial,n))
                self.assertEqual(k["returned"],k["order"]["number"])

    def test_paired_archives(self):
        pairs=report()["pairs"]
        self.assertEqual(len(pairs),10)
        self.assertEqual(sum(p["same_source"] for p in pairs),4)
        for p in pairs:
            self.assertTrue(p["predicted"] and p["same_start"] and p["same_transition"])
            self.assertEqual(p["calendar"]["ticks"],3600)
            self.assertIsNone(p["calendar"]["first"])
            self.assertEqual(p["same_history"],p["same_source"])
            self.assertEqual(p["same_track"],p["same_source"])
            self.assertEqual(p["allocation_check"]["exact_steps"],3600 if p["same_source"] else 0)
            self.assertEqual(p["allocation_check"]["predicted_mismatches"],0)
            for name,s in p["members"].items():
                self.assertTrue(s["meta_equal"] and s["expected"])
                if p["same_source"]:
                    self.assertTrue(s["same"])
                    self.assertEqual(s["fields"],[])
                else:
                    position=49660032 if name=="autosave_2312.07.01" else 50054357
                    self.assertFalse(s["same"])
                    self.assertEqual(s["fields"],[dict(offset=position,depth=2,handle=268436558,values=[5,6])])

    def test_missing_save_is_preserved(self):
        data=report()
        self.assertEqual(data["initial_group"],dict(requested=4,complete=False,manual_archives=3,
            tags=["eq19rOL","eq19rRAL","eq19rRAH","eq19rOH"]))
        trial=data["incomplete"]
        self.assertIsNone(trial["manual_archive"])
        self.assertFalse(trial["complete"])
        self.assertTrue(trial["year_reached"])
        self.assertEqual(trial["tag"],"eq19rOH")
        self.assertEqual(trial["identity"],ORIGINAL)
        self.assertEqual(len(trial["menu"]),2)
        self.assertTrue(all(trial["files"].values()))
        self.assertEqual((trial["steps"],trial["controllers"]),(3600,241810))
        self.assertEqual(trial["different_common_fields"],[])
        self.assertIsNone(trial["timeline"]["first"])
        self.assertNotIn(trial["tag"],{r["tag"] for r in data["runs"]})
        extra=data["separate_menu_trials"]
        self.assertEqual([r["tag"] for r in extra],["eq19xOH","eq19xRAH"])
        self.assertTrue(all(r["wait_ms"]==1250 and r["attempts"]==1 for r in extra))
