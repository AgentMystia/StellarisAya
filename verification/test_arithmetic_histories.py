from pathlib import Path
import json
import unittest

from patcher import ORIGINAL,V25G,V25H,V25I,V25RA,V26B,angle_product


def load(name):
    return json.loads((Path(__file__).resolve().parents[1]/"evidence"/(name+".json")).read_bytes())


class Annual(unittest.TestCase):
    def verify_group(self,record,versions,prefix):
        control=load("v24-control")
        self.assertEqual(set(record),set(versions)|{"dlc"})
        for key in ("host","local","date","tick","settings","controllers","paused","script"):
            self.assertEqual(record["dlc"][key],control["dlc"][key])
        self.assertEqual({x["image"] for x in record["dlc"]["images"]},{ORIGINAL,*versions.values()})
        for key,identity in versions.items():
            cases=record[key]
            self.assertEqual(set(cases),set(control["K"]))
            ticks=controllers=0
            for date,trial in cases.items():
                reference=control["K"][date]
                self.assertEqual(trial["images"],{ORIGINAL:"B",identity:"C"})
                self.assertEqual(trial["save"],reference["save"])
                self.assertEqual(trial["settings"],reference["settings"])
                self.assertEqual(trial.get("trade_input"),reference.get("trade_input"))
                self.assertTrue(trial["same_history"])
                a,b=trial["runs"]
                self.assertEqual(a,reference["runs"][0])
                self.assertEqual(b,a|dict(role="C",tag=prefix+date[:4]+key))
                pair,=trial["pairs"]
                self.assertTrue(pair["observations_equal"])
                self.assertEqual(pair["visible_differences"],[])
                self.assertEqual(pair["synchronous"],reference["pairs"][0]["synchronous"])
                ticks+=pair["synchronous"]["ticks"]
                controllers+=b["controller_records"]
            self.assertEqual((ticks,controllers),(14382,932070))

    def test_both_layouts(self):
        self.verify_group(load("v25-control"),dict(H=V25H,I=V25I),"eq10s")

    def test_guarded_layout(self):
        self.verify_group(load("v25g-control"),dict(G=V25G),"eq11s")

    def test_range_and_band_layouts(self):
        self.verify_group(load("v26-control"),dict(RA=V25RA,BN=V26B),"eq16s")

    def test_fourth_root_and_angle(self):
        self.verify_group(load("v28m-control"),dict(M=angle_product.PRODUCT),"eq25s")

    def test_v30d_full_dlc(self):
        from benchmarks.guarded_years import L
        actual = load("v30d-control")
        self.verify_group(actual, {L.role:L.identity}, L.prefix+"s")
        raw = load("v30d/raw")
        self.assertEqual(raw["product"], L.identity)
        for date, group in actual[L.role].items():
            row = raw["years"][date[:4]]
            self.assertEqual([row["reference"],row["trial"]], [run["tag"] for run in group["runs"]])
            self.assertEqual(len(row["identical_saves"]), 3)
            self.assertGreater(row["files"]["home/ticks.bin"]["bytes"], 0)
        self.assertEqual(raw["poll"]["paused"],670358565)
        self.assertEqual(raw["poll"]["polls"]["eq33s2310L"], [670358563])
        self.assertEqual(raw["poll"]["polls"]["eq33s2310L"],raw["poll"]["polls"]["eq12pAO"])

    def test_carry_and_motion(self):
        from benchmarks.guarded_years import J
        proof=load("proof-v29cb")
        self.assertEqual(proof["product"],J.identity)
        self.assertEqual(proof["parent"],angle_product.PRODUCT)
        run=load("v29cb-control")
        self.verify_group(run,{J.role:J.identity},J.prefix+"s")
        for date,case in run[J.role].items():
            prior=load("v28m-control")["M"][date]
            tag=J.prefix+"s"+date[:4]+J.role
            self.assertEqual(case["pairs"],[prior["pairs"][0]|dict(tags=["eq03s"+date[:4]+"A",tag])])
            self.assertEqual(case["runs"][1],prior["runs"][1]|dict(tag=tag))

    def test_motion_natural_load(self):
        from benchmarks import guarded_release as release,guarded_years as trials
        study=load("v28m-late")
        table=release.natural(study,load("v28m-control"),cohort=trials.M)
        self.assertEqual((table["groups"],table["runs"]),(3,12))
        self.assertEqual(table["positive"],dict(A=0,M=2))
        self.assertTrue(table["consistent"])
        self.assertFalse(table["both_signs"])
        self.assertFalse(table["same_observed_set"])
        self.assertEqual(table["empirical_total_variation"],[1,3])
        self.assertEqual(table["paired_per_history"],4)
        self.assertEqual(study["coverage"],{"A":[False],"M":[False,True]})
        self.assertEqual([p["tags"] for p in study["within_sign"]],
                         [[f"eq25rA{n}",f"eq25rM{v}"] for n,v in enumerate((1,3,4,5),1)])
        for p in study["within_sign"]:
            self.assertTrue(p["same_history"])
            self.assertEqual(p["synchronous"],dict(ai_changes=0,first=None,global_changes=0,ticks=3594))
