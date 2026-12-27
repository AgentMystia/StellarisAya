"""Test the joint release report with synthetic timings and measured fixed inputs."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from benchmarks import guarded_release as report,guarded_years as annual


def fixed():
    return json.loads((report.ROOT/"evidence/v25g-control.json").read_bytes())


def late(info,bits):
    runs=[]
    for which,sign in zip(report.NATURAL[:len(bits)],bits,strict=True):
        row=dict(tag="eq11r"+which,role=which[0],history="a"*64 if sign else "b"*64,
                 predicted_positive=sign,before=961356022,after=961365363+2*sign,
                 route=dict(positive=sign,low_byte=7,entry_rva="0x1a9763c",power=43295744,queries=1))
        runs.append(row|dict.fromkeys(report.RUN_KEYS,int(sign)))
    classes={k:sorted(set(r["predicted_positive"] for r in runs if r["role"]==k)) for k in ("A","G")}
    return dict(input=info["G"][report.DATES[-1]]["save"],runs=runs,coverage=classes,
                consistent=True,two_signs=all(len(v)==2 for v in classes.values()))


def experiment():
    info=fixed()
    dlc=info["dlc"]
    tests={}
    for key,(mode,date) in report.SCENES.items():
        data=tests[key]=dict(mode=mode,date=date,products=report.PRODUCTS,content=dlc["host"],
                             settings=dlc["settings"],objects=65,paused=dlc["paused"],runs=[])
        if date in report.DATES:
            data["save"]=info["G"][date]["save"]
        for label,t in zip(annual.ORDER,(102,92,81,82,93,103),strict=True):
            row=dict(label=label,image=annual.PRODUCTS[label[0]],tag="eq11"+key+label,seconds=t)
            data["runs"].append(row|dict.fromkeys(annual.VISIBLE,"fixed")|dict.fromkeys(annual.UI,t))
        data["summary"]=annual.summarize(data)
    checkpoints=[dict(date=f"{y}.03.25",counter=y) for y in range(2311,2321)]
    decade=dict(save=info["G"][report.DATES[2]]["save"],content=dlc["host"],start=dlc["paused"],
                settings=dlc["settings"],annual=[{"date":True,"counter":True} for _ in checkpoints],
                runs=[],different=[])
    for k in "AG":
        row=dict(tag="eq11d"+k,product=annual.PRODUCTS[k],seconds=[100.0]*10,
                 checkpoints=deepcopy(checkpoints),retained_autosaves=["test"]*5)
        decade["runs"].append(dict.fromkeys(report.DECADE_FIELDS,"sample")|row)
    return info,late(info,[False,True,False,True]),tests,decade


class Release(unittest.TestCase):
    def test_observed_route_groups(self):
        data=json.loads((report.ROOT/"evidence/v25g-late.json").read_bytes())
        summary=report.natural(data,fixed())
        self.assertTrue(summary["consistent"] and summary["both_signs"] and summary["same_observed_set"])
        self.assertEqual((summary["groups"],summary["runs"],summary["paired_per_history"]),(2,8,2))
        self.assertEqual(summary["positive"],{"A":1,"G":3})
        self.assertEqual(summary["empirical_total_variation"],[1,2])
        outcomes=list(summary["histories"].values())
        self.assertEqual(len(outcomes),2)
        self.assertEqual({x["final_count"] for x in outcomes},{972219193,972239057})
        self.assertEqual([x["final_count"] for x in outcomes if x["same_fixed_original"]],[972239057])
        self.assertEqual({x["positive"] for x in data["within_sign"]},{False,True})
        for pair in data["within_sign"]:
            self.assertTrue(pair["same_history"])
            self.assertEqual(pair["synchronous"],dict(ticks=3594,first=None,global_changes=0,ai_changes=0))
        fork=data["first_pair"]
        self.assertEqual(fork["first"]["counts"],[961365363,961365365])
        self.assertEqual((fork["first"]["index"],fork["first_controller"]["lag"]),(2398,340))
        self.assertEqual((fork["global_changes"],fork["ai_changes"]),(1196,786))

    def test_full(self):
        report1=report.audit(*experiment())
        self.assertEqual(len(report1["historical_checks"]),6)
        self.assertTrue(all(report1["historical_checks"].values()))
        self.assertFalse(report1["performance"]["unresolved_or_slower"])
        self.assertEqual(report1["late"]["paired_per_history"],2)

    def test_stopping(self):
        ref=fixed()
        initial=[False,True,False,False]
        partial=late(ref,initial)
        with self.assertRaises(ValueError):
            report.natural(partial,ref)
        r=report.natural(partial,ref,complete=False)
        self.assertFalse(r["same_observed_set"])
        self.assertEqual(r["empirical_total_variation"],[1,2])
        extra=late(ref,[False,False,True,True]+initial)
        with self.assertRaisesRegex(ValueError,"stopping"):
            report.natural(extra,ref)
        valid=late(ref,initial+[True,False,True,False])
        r=report.natural(valid,ref)
        self.assertTrue(r["same_observed_set"])
        self.assertFalse(r["same_counts"])
        self.assertEqual(r["empirical_total_variation"],[1,4])
        self.assertEqual(r["paired_per_history"],3)
        valid["runs"][0]["paused"]=1
        with self.assertRaisesRegex(ValueError,"conflicting"):
            report.natural(valid,ref)

    def test_unpaired_and_decade_failure(self):
        fixed_record,natural,times,decade=experiment()
        annual_trial=times["m2320"]
        for j in (2,3):
            annual_trial["runs"][j]["effects"]="different"
        with self.assertRaisesRegex(ValueError,"timing claims"):
            report.screening(times)
        annual_trial["summary"]=annual.summarize(annual_trial)
        decade["runs"][1]["checkpoints"][3]["counter"]+=1
        with self.assertRaisesRegex(ValueError,"projections"):
            report.decades(decade)
        decade["different"]=["checkpoints"]
        decade["annual"][3]["counter"]=False
        final=report.audit(fixed_record,natural,times,decade)
        self.assertFalse(final["historical_checks"]["default_decade"])
        self.assertEqual(final["decade"]["first_annual"],4)
        self.assertFalse(final["historical_checks"]["default_years"])
        self.assertIsNone(final["historical_checks"]["matched_nonregression_vs_v9"])
        self.assertIn("incomplete_pairing",final["performance"]["unresolved_or_slower"]["m2320/R/seconds"])

    def test_multiple_history_weights(self):
        p=Counter("aabb")
        self.assertEqual(report.distance(p,Counter("ba")),[0,1])
        self.assertEqual(report.distance(p,Counter("cccc")),[1,1])
        self.assertEqual(report.distance(p,Counter("aaab")),[1,4])
        with self.assertRaises(ValueError):
            report.distance(p,Counter())
