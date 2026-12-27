"""Check identities separately from the per-launch counter feasibility test."""
from copy import deepcopy
from unittest import TestCase

from benchmarks import six_histories as six


class SynchronousCoverage(TestCase):
    def setUp(self):
        self.control=six.load("v29cb-control")
        self.records={d:six.load("v29cb-sync-"+d[:4]) for d in six.EXTRA}

    def test_six_fixed_inputs(self):
        result=six.report(self.control,self.records)
        self.assertEqual(result,six.load("v29cb-six"))
        self.assertEqual(result["image"],six.J.identity)
        self.assertEqual(result["ticks"],21576)
        self.assertEqual(len(result["years"]),6)
        self.assertEqual(sum(result["years"][d]["controllers"][0] for d in six.DATES),932070)
        self.assertEqual(result["years"][six.EXTRA[0]]["ticks"],3596)
        self.assertEqual(result["years"][six.EXTRA[1]]["ticks"],3598)
        for date,case in self.records.items():
            a,b=case["comparison"]["runs"]
            for label,item in case["individual"].items():
                rows=case["profiles"][label]["rows"]
                self.assertEqual(item["rows"],rows+3600-six.PHASE[date])
                self.assertLessEqual(item["minimum_peak_drop"],case["joint"]["minimum_peak_drop"])
            self.assertEqual(case["same_ticks"],a["ticks_sha256"]==b["ticks_sha256"])
            self.assertEqual(case["comparison"]["same_history"],a["history"]==b["history"])

    def test_refuse_reordered_or_missing_readings(self):
        for error in ("history","phase","row","tag","predicted","inputs","wrong_duration","clocks"):
            control=deepcopy(self.control)
            more=deepcopy(self.records)
            old=more[six.EXTRA[0]]
            new=more[six.EXTRA[1]]
            if error=="history":
                old["comparison"]["runs"][0]["ticks_sha256"]="0"*64
            elif error=="phase":
                new["comparison"]["start"]["tick"]=0
            elif error=="row":
                old["profiles"]["J"]["rows"]-=1
            elif error=="tag":
                old["comparison"]["runs"].reverse()
            elif error=="predicted":
                s=new["earlier"]["J"]
                s["prediction"]=not s["prediction"]
            elif error=="inputs":
                new["comparison"]["save"]=old["comparison"]["save"]
            elif error=="wrong_duration":
                new["comparison"]["pairs"][0]["synchronous"]["ticks"]=3600
            else:
                control["J"]["2310.03.25"]["trade_input"]["calls"]-=1
            with self.assertRaises(ValueError,msg=error):
                six.report(control,more)

    def test_observed_july_counterexamples(self):
        result=six.saved()
        self.assertEqual(result["controllers"],[1386023]*2)
        self.assertEqual(result["paired"],6)
        proposed={six.EXTRA[0]:(140162764,140174271,155193703,203191,5357),
                  six.EXTRA[1]:(35856466,35871873,50475419,250762,8577)}
        for date,(current,earlier,endpoint,controllers,profile) in proposed.items():
            trial=self.records[date]
            self.assertEqual(result["years"][date]["controllers"],[controllers]*2)
            self.assertEqual(result["years"][date]["end_counts"],[endpoint]*2)
            self.assertEqual(result["supplemental"][date]["asynchronous"],profile)
            self.assertEqual(trial["joint"]["minimum_peak_drop"],0)
            self.assertIsNone(trial["connection"])
            self.assertFalse(trial["matches_older"])
            self.assertTrue(trial["same_ticks"])
            self.assertEqual(trial["earlier"],{k:dict(different=["autosaves"],prediction=date==six.EXTRA[0])
                                               for k in "AJ"})
            for name,row in trial["archives"].items():
                self.assertEqual(row["entries"]["A"],row["entries"]["J"])
                diff=row["against_first"]["older"]
                self.assertTrue(diff["meta"]["equal"])
                if name.endswith("07.01"):
                    self.assertEqual(diff["gamestate"]["first_labels"],["tick","tick"])
                    positions=row["position"]
                    self.assertEqual([(positions[k]["tick"],positions[k]["count"]) for k in ("A","J","older")],
                                     [(2,current),(2,current),(4,earlier)])
                else:
                    self.assertTrue(diff["gamestate"]["equal"])

    def test_removing_the_monthly_pause(self):
        data=six.load("phase2307")
        self.assertEqual(data["previous"],six.fingerprint(self.records["2307.03.17"]))
        self.assertTrue(data["current"]["same_history"])
        self.assertNotIn("observer",data["current"])
        self.assertEqual(data["all_processes"]["minimum_peak_drop"],0)
        self.assertEqual(data["all_processes"]["rows"],35866)
        self.assertEqual(len(data["windows"]),8)
        for label,obs in data["windows"].items():
            self.assertEqual(obs["saved"],[2,140162764] if label.startswith("wait") else [4,140174271])
            samples={(tick,value) for _,tick,value in obs["asynchronous"]["records"]}
            self.assertTrue({(2,140162764),(4,140174271)}<=samples)
            if "synchronous" in obs:
                self.assertEqual(obs["counts_at_4"],[140174273])
        for key in ("nowA","nowJ"):
            trial=data["predictions"][key]
            self.assertTrue(trial["phase"] and trial["bytes"] and all(trial["stay"].values()))
            self.assertEqual(trial["against_timed"],[])
            self.assertEqual(trial["ticks"],dict(waitA=True,waitJ=True))
            self.assertEqual(trial["observations"],["autosaves_sha256","history"])
