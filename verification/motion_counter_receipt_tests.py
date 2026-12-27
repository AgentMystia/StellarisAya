"""Recheck saved annual counter claims with public records alone."""
from copy import deepcopy
from itertools import combinations
from unittest import TestCase

from benchmarks.guarded_years import G,M,VISIBLE
from .annual_counter_report import EVIDENCE,ROOT,digest,load
from .motion_counter_records import DATE,LATE,RETAINED
from .motion_counter_path import check_public


def read(name):
    return load(EVIDENCE/f"v28m-counter-{name}.json")


class Witnesses(TestCase):
    def witness(self,result):
        self.assertLessEqual(result["own_drop"],result["drop"])
        check_public(result)
        if result["drop"]:
            # At D the same edge must no longer refute the feasible placement.
            broken=deepcopy(result)
            broken["drop"]+=1
            with self.assertRaises(ValueError):
                check_public(broken)

    def annual(self,row):
        raw,bounded=row["samples"],row["bounded"]
        self.witness(bounded)
        self.assertLessEqual(raw["day_only"]["largest"],raw["minimum_peak_drop"])
        self.assertLessEqual(raw["minimum_peak_drop"],bounded["drop"])
        if raw["minimum_peak_drop"]:
            proof=raw["lower"]
            self.assertEqual(digest(proof["chain"]),proof["sha256"])
            self.witness(dict(drop=raw["minimum_peak_drop"],own_drop=raw["max_observed_drop"],
                              first=bounded["first"],last=bounded["last"],
                              lower=dict(reason=proof["reason"],events=proof["chain"])))

    def test_late_pairs(self):
        data=read("late")
        for cohort in (G,M):
            screen=load(ROOT/"benchmarks"/(cohort.version+"-m2320.json"))
            forks=load(EVIDENCE/(cohort.version+"-m2320-forks.json"))
            old={r["label"]:r for r in screen["runs"]}
            exact=data["trials"][cohort.version]
            self.assertEqual(exact["screen"],digest(screen))
            self.assertEqual(data["start"],screen["start"])
            self.assertEqual(data["save"],screen["save"])
            expected=[label for label in cohort.order if cohort==M or label[0]!="R"]
            self.assertEqual(set(exact["pairs"]),{"/".join(p) for p in combinations(expected,2)})
            for key,row in exact["pairs"].items():
                a,b=key.split("/")
                self.annual(row)
                self.assertEqual(row["visible"],{k:old[a][k]==old[b][k] for k in VISIBLE})
                previous=forks["separation"]["by_pair"][key]
                self.assertEqual(row["samples"]["day_only"]["first"],
                                 [previous["day"],previous["gap"]] if previous else None)
                for date,v in forks["archives"].items():
                    eq={k:v["entries"][a][k]==v["entries"][b][k] for k in ("meta","gamestate")}
                    eq["position"]=v["position"][a]==v["position"][b]
                    self.assertEqual(row["save_agreement"][date],eq)

    def test_independent_input(self):
        bank=read("archives")
        source=bank["standalone"]["saved"]
        self.assertEqual(source["packed"],read("late")["save"])
        for cohort in (G,M):
            prior=load(EVIDENCE/(cohort.version+"-decade.json"))
            for run in prior["runs"]:
                item=bank["runs"][run["tag"]]
                self.assertEqual(item["decade"],digest(prior))
                self.assertEqual(len(item["files"]),15)
                for row in run["checkpoints"]:
                    blob=item["files"][row["date"]]
                    self.assertEqual(blob["members"],row["archive"])
                    self.assertEqual(blob["position"]["count"],row["global_count"])
                    self.assertEqual(blob["position"]["tick"],0)
                self.assertEqual({date:item["files"][date]["members"] for date in RETAINED},
                                 run["retained_autosaves"])
                last=item["files"][LATE]
                self.assertEqual(last["packed"]==source["packed"],item["same_input_file"])
                self.assertEqual(last["members"]==source["members"],item["same_members"])
                self.assertEqual(last["position"]==source["position"],item["same_calendar_and_count"])
                self.assertEqual(last["position"]==bank["standalone"]["loaded"],item["same_as_loaded"])

    def test_continuity(self):
        bank=read("archives")
        data=read("years")
        self.assertEqual(digest(bank),data["bank"])
        self.assertEqual(set(data["runs"]),{"eq11dA","eq11dG","eq25dA","eq25dM"})
        self.assertEqual(len(data["first_year_controls"]),8)
        for row in data["first_year_controls"].values():
            self.annual(row)
        for label,result in data["runs"].items():
            rows=result["calendar"]
            self.assertEqual(len(rows),11)
            self.assertEqual((rows[0]["date"],rows[-1]["date"]),(DATE,LATE))
            self.assertEqual(sum(len(x["marks"]) for x in rows),5)
            for year,row in enumerate(rows):
                d,t,c=row["checkpoint"]
                self.assertEqual((d,t),(831684+360*year,0 if year else 6))
                if year:
                    self.assertEqual(c,bank["runs"][label]["files"][row["date"]]["position"]["count"])
                    self.assertEqual(c-row["prior"][2],row["counts_to_pause"])
                if year<10:
                    self.assertEqual(row["next"][2]-c,row["counts_after_pause"])
            self.assertEqual(len(result["events"]["between_completions"]),11)
        for result in (data["trials"]|data["cross"]).values():
            with_pause=result["with_checkpoints"]
            a,b=[data["runs"][k]["calendar"] for k in result["runs"]]
            self.witness(with_pause["joint"])
            total=0
            for i,(r,q) in enumerate(zip(result["years"],with_pause["years"],strict=True),1):
                self.witness(r["observed"])
                self.witness(q)
                self.assertEqual(r["observed"]["rows"],a[i]["completed_rows"]+b[i]["completed_rows"])
                self.assertEqual(q["rows"],r["observed"]["rows"]+4+len(a[i]["marks"])+len(b[i]["marks"]))
                self.assertEqual(total,r["start_delta"])
                total+=r["net_change_difference"]
                self.assertEqual(total,r["delta"])
                self.assertEqual(total,b[i]["checkpoint"][2]-a[i]["checkpoint"][2])
            self.assertEqual(sum(q["rows"] for q in with_pause["years"]),with_pause["joint"]["rows"]+18)
            for q in with_pause["checkpoint_only_years"].values():
                self.witness(q)
            if with_pause["checkpoint_only_joint"] is not None:
                self.witness(with_pause["checkpoint_only_joint"])
            bounds=with_pause["limits"]
            self.assertEqual(bounds["lower"],max(q["drop"] for q in with_pause["years"]))
            self.assertLessEqual(bounds["lower"],with_pause["joint"]["drop"])
            self.assertLessEqual(with_pause["joint"]["drop"],bounds["upper"])

    def test_opening_order_and_names(self):
        data=read("events")
        a,m=data["eq25dA"],data["eq25dM"]
        self.assertEqual(a["period1"][:3],m["period1"][:3])
        self.assertEqual([r["line"] for r in m["period1"][3:6]],[1822,1825,1853])
        self.assertTrue(all(r["date"]=="2310.9.23" for r in m["period1"][3:6]))
        for launch,entry,date,day in ((a,3,"2310.12.1",831935),(m,6,"2310.11.1",831905)):
            effect,choice=launch["period1"][entry:entry+2]
            self.assertEqual((effect["source"],effect["date"],effect["line"]),
                             ("events/synthetic_dawn_events.txt",date,1495))
            self.assertEqual((choice["event"],choice["option"],choice["id"]),("syndaw.1025",0,2387))
            self.assertEqual(launch["first_input"],[day,2,"Return"])
        for tag in data:
            events=data[tag]["choices"]
            self.assertEqual(events[1]["id"],2388)
            self.assertEqual(events[1]["event"],"syndaw.1025" if tag in ("eq25dM","eq11dA") else "enclave.2035")
            self.assertEqual(sum(r["human"]==-1 for r in events),2)
