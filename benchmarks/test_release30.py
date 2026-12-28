"""Recompute the public comparison, including rejected and unmatched samples."""
from copy import deepcopy
import csv
from decimal import Decimal
import io
import json
from unittest import TestCase

from . import release30 as bench


class Pairs(TestCase):
    def test_all_native_workloads_and_controls(self):
        buf = io.StringIO()
        csv.writer(buf,lineterminator="\n").writerows(bench.movement())
        self.assertEqual(buf.getvalue().encode(), (bench.HERE/"v30d-motion.csv").read_bytes())
        rows = list(csv.DictReader(io.StringIO(buf.getvalue())))
        self.assertEqual(len({(r["inputs"],r["group"]) for r in rows}),42)
        for key in ("A","B"):
            self.assertTrue(all(r["faster_than_"+key]==r["orders"]=="8" and
                                float(r["worst_pair_"+key+"_pct"])<0 for r in rows))
        self.assertEqual(sum(int(r["faster_than_v9"]) for r in rows),304)

    def test_pair_before_aggregation(self):
        row = bench.compare(dict(A=[10,20],L=[9,16]))
        self.assertAlmostEqual(row["change_pct"],-15)
        self.assertNotAlmostEqual(row["change_pct"],100*(row["v30d"]/row["stock"]-1))
        self.assertEqual(row["direction"],"mixed")

    def test_use_both_signs_and_within_image_spread(self):
        for a,b,result in (([100,100],[99,99],"faster"), ([99,99],[100,100],"slower"),
                           ([100,102],[99,101],"mixed"), ([100,100],[99,102],"mixed"),
                           ([100],[90],"single")):
            with self.subTest(a=a,b=b):
                self.assertEqual(bench.compare(dict(A=a,L=b))["direction"],result)

    def test_invalid_counts_or_duration(self):
        for values in ([],[1,2,3],[0],[-1],[float("inf")],[float("nan")],[True]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                bench.compare(dict(A=values,L=values))
        with self.assertRaises(ValueError):
            bench.compare(dict(A=[1,2],L=[1]))


class Release(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = bench.validate(json.loads(bench.REPORT.read_bytes()))

    def test_public_csv_preserves_each_metric_pair(self):
        buf = io.StringIO()
        csv.writer(buf,lineterminator="\n").writerows(bench.table(self.data))
        self.assertEqual(buf.getvalue().encode(), bench.REPORT.with_suffix(".csv").read_bytes())
        self.assertEqual(sum(len(s.labels) for s in bench.SCENARIOS),54)
        self.assertEqual({s.date for s in bench.SCENARIOS if s.mode=="sim"},set(bench.DATES))
        self.assertEqual({s.date for s in bench.SCENARIOS if s.mode=="serialtime"},set(bench.DATES[:4]))
        years = [r for r in bench.table(self.data) if r[2]=="year_s"]
        self.assertEqual(len(years),23)
        totals = self.data["annual_totals"]
        for name,rows in (("all",years),("matched",[r for r in years if r[7]]),
                ("both_matched",[r for i,r in enumerate(years) if r[7] and i^1<len(years) and years[i^1][7]])):
            self.assertEqual(totals[name]["pairs"],len(rows))
            self.assertAlmostEqual(totals[name]["seconds_saved"],sum(r[4]-r[5] for r in rows))

    def test_old_processes_have_not_been_resampled(self):
        for name,source,field,key in (("ui2310","u","full_ms","frame_ms"),
                ("serialtime2307","y2307","year_s","seconds")):
            old = json.loads((bench.HERE/f"v30d-{source}.json").read_bytes())
            self.assertEqual(old["content"],self.data["content"])
            self.assertEqual([(r["tag"],r[key]) for r in old["runs"] if r["label"][0]!="R"],
                             [(r["tag"],r["metrics"][field]) for r in self.data["scenarios"][name]["runs"]])

    def test_cross_checks_do_not_allow_silent_drops(self):
        for change in (lambda r: r["scenarios"].pop("sim2200"),lambda r:r.update(interrupted=[]),
                       lambda r:r.update(plan="unknown"),
                       lambda r:r["scenarios"]["year2310"]["runs"].reverse(),
                       lambda r:r["scenarios"]["serialtime2307"]["summary"].update(same_history=0)):
            d = deepcopy(self.data)
            change(d)
            with self.assertRaises(ValueError):
                bench.validate(d)

    def test_identity_and_boundary_checks_survive_recalculation(self):
        changes = [
            ("sim2200",lambda r:r.update(image=bench.IMAGES["L"])),
            ("sim2200",lambda r:r.update(save=bench.SAVES[bench.DATES[1]])),
            ("sim2200",lambda r:r["options"].update(workers=0)),
            ("sim2200",lambda r:r["history"].pop("actions")),
            ("sim2200",lambda r:r["annual"][0].update(global_count=0)),
            ("serialtime2310",lambda r:r["year_seconds"].pop()),
            ("serialtime2310",lambda r:r["history"]["saves"].popitem()),
            ("play2310",lambda r:r["finish"].update(ticks=304)),
            ("play2310",lambda r:r["history"]["daily"].pop()),
            ("play2310",lambda r:r["selection"].pop("system")),
            ("ui2310",lambda r:r["frames"].clear()),
            ("ui2310",lambda r:r["drag_ms"].pop()),
        ]
        for name,change in changes:
            rows = deepcopy(self.data["scenarios"][name]["runs"])
            change(rows[0])
            spec, = (s for s in bench.SCENARIOS if s.name==name)
            with self.subTest(name=name), self.assertRaises(ValueError):
                bench.summarize(spec,rows)

    def test_later_divergence_does_not_change_paused_phase(self):
        data = deepcopy(self.data)
        scene = data["scenarios"]["play2310"]
        spec, = (s for s in bench.SCENARIOS if s.name=="play2310")
        scene["runs"][1]["history"]["daily"][0] = scene["runs"][0]["history"]["daily"][0]+1
        scene["summary"] = bench.summarize(spec,scene["runs"])
        self.assertEqual(scene["summary"]["pairs"][0]["first_different_day"],1)
        times = scene["summary"]["metrics"]
        self.assertEqual(times["days30_s"]["direction"],"different_history")
        self.assertIsNone(times["days30_s"]["throughput_pct"])
        self.assertEqual(times["system_ms"]["matched"],2)
        out = {r[2]:r[7] for r in bench.table(data) if r[0]=="play" and r[3]==1}
        self.assertFalse(out["days30_s"])
        self.assertFalse(out["playing_ms"])
        self.assertTrue(out["system_ms"])

    def test_recorded_stock_reruns_and_first_save_differences(self):
        record = json.loads((bench.HERE.parent/"evidence/v30d/bench-differences.json").read_bytes())
        self.assertEqual(record["report"],bench.digest(self.data))
        events = record["events_2274"]
        target = events["eq34n2274L1"]["events"]
        for event,key in zip(target,("eq25m2274A2","eq25m2274A2","eq26mA3"),strict=True):
            def selection(item):
                return tuple(item[k] for k in ("event","day","tick","response","option"))
            self.assertEqual(events[key]["image"],bench.IMAGES["A"])
            self.assertIn(selection(event),map(selection,events[key]["events"]))
        self.assertEqual(events["eq26mA3"]["observer"],"leader-effect")
        self.assertIsNone(events["eq25m2274A2"]["observer"])
        original = [e["event"] for e in events["eq26mA6"]["events"]]
        selected = [e["event"] for e in target]
        self.assertCountEqual(selected,original)
        self.assertNotEqual(selected,original)
        for spec in bench.SCENARIOS:
            if spec.mode not in bench.ANNUAL:
                continue
            rows = dict(zip(spec.labels,self.data["scenarios"][spec.name]["runs"],strict=True))
            pairs = record["comparisons"][spec.name]
            expected = {"A1/L1"} if len(rows)==2 else {"A1/L1","A2/L2","A1/A2","L1/L2"}
            self.assertEqual(set(pairs),expected)
            for key,item in pairs.items():
                a,b = (rows[k] for k in key.split("/"))
                self.assertEqual(item["history"],bench.differences(a["history"],b["history"]))
                for part in ("archive","meta","gamestate"):
                    def entries(row):
                        if part=="archive":
                            return row["history"]["saves"]
                        return {k:data[part] for k,data in row["members"].items()}
                    x,y = entries(a),entries(b)
                    unmatched = [k for k in set(x)|set(y) if x.get(k)!=y.get(k)]
                    first = min(unmatched,default=None,
                                key=lambda k:(k[-10:],0 if k.startswith("autosave") else 1))
                    self.assertEqual(item["first_"+part],first)
                self.assertEqual(item["same_gamestate"],item["first_gamestate"] is None)

    def test_six_synchronous_years_are_independent_of_the_timing_set(self):
        report = json.loads((bench.HERE.parent/"evidence/v30d/extended.json").read_bytes())
        self.assertEqual(report["products"],bench.IMAGES)
        timing = {r["tag"] for case in self.data["scenarios"].values() for r in case["runs"]}
        for date in bench.DATES:
            row = report["scenes"][date]
            self.assertTrue(timing.isdisjoint(row["tags"]))
            self.assertEqual(row["save"],bench.SAVES[date])
            self.assertEqual(row["load_draws"],row["start"]["count"]-row["saved_count"])
            n = 3600-row["start"]["tick"]
            self.assertEqual(row["synchronous"],dict(first=None,ticks=n,ai_changes=0,global_changes=0))
            self.assertEqual(row["tick_stream"]["bytes"],
                             22*n+32*row["controller_records"]+4*row["country_ids_without_controller"])
            self.assertEqual(len(row["archives"]),3)
        self.assertEqual(self.data["cutoff"]["tag"],"eq34s2310L2")
        self.assertEqual(len(self.data["scenarios"]["serialtime2310"]["runs"]),2)

    def test_clicks_and_world_targets_remain_separate(self):
        cases = json.loads((bench.HERE.parent/"evidence/v30d/extended.json").read_bytes())["scenes"]
        dock,move,resumed = (cases[k] for k in ("dock","move","resumemove"))
        selection = self.data["scenarios"]["play2310"]["runs"][0]["selection"]["system"]
        for row in (dock,move):
            self.assertEqual((row["selection"],row["fleets"],row["draws"]),(selection,51,102))
            self.assertEqual(row["commands"]["A"]==row["commands"]["L"],row["same_orders"])
        for row in (dock,move,resumed):
            self.assertEqual(row["synchronous"]["ticks"],3594)
        self.assertTrue(dock["same_orders"])
        self.assertFalse(move["same_orders"])
        self.assertEqual(resumed["writer"],move["tags"][0])
        self.assertEqual(resumed["load_draws"],resumed["load_count"]-resumed["saved_count"])
        source = move["archives"]["2310.03.25move"]
        self.assertFalse(source["zip_bytes_equal"])
        self.assertEqual(resumed["save"],source["sha256"][0])
        self.assertEqual((len(dock["archives"]),len(resumed["archives"])),(4,3))
        history = cases["projection"]
        for i,key in enumerate(move["tags"]):
            projected = history[key]
            self.assertEqual(projected["points"],204)
            self.assertEqual(projected["commands"],move["commands"]["AL"[i]])
            self.assertEqual(projected["state"],source["members"][i]["gamestate"]["sha256"])
        stock = [history[tag] for tag in ("orderA","orderA2",move["tags"][0])]
        self.assertEqual({r["image"] for r in stock},{bench.IMAGES["A"]})
        self.assertEqual(len({r["year"]["paused"] for r in stock}),1)
        self.assertEqual(len({r["year"]["gamestate"]["sha256"] for r in stock}),3)
        reference,trial = history["orderA2"],history[move["tags"][1]]
        self.assertEqual(reference["commands"],trial["commands"])
        self.assertEqual(reference["year"]["gamestate"],trial["year"]["gamestate"])
        self.assertEqual(trial["same_zip_as_orderA2"],{"2310.03.25move":True,"2311.03.25":True})
        self.assertEqual(move["archives"]["2311.03.25"]["gamestate"]["changed"],["ships","fleet"])

    def test_natural_failure_was_replayed_from_the_measured_save(self):
        report = json.loads((bench.HERE.parent/"evidence/v30d/situation-replay.json").read_bytes())
        launches = self.data["scenarios"]["sim2307"]["runs"]
        for label,row in zip(bench.LABELS,launches,strict=True):
            record = report["sources"][label]
            self.assertEqual(record["tag"],row["tag"])
            self.assertEqual(record["error_log"],row["history"]["error_log"])
            self.assertEqual(record["january"]["sha256"],row["history"]["saves"]["autosave_2308.01.01"])
            self.assertEqual(record["anniversary"]["sha256"],row["history"]["saves"]["2308.03.17"])
        sample = report["sources"]["L1"]
        start = sample["january"]
        self.assertEqual(start["pending"]["owner"],start["situation"]["owner"])
        self.assertEqual(Decimal(start["situation"]["progress"])+report["rules"]["amount"],Decimal("-22.875"))
        replay = report["replay"]
        self.assertEqual(replay["source"],start["sha256"])
        self.assertTrue(replay["same_event"] and replay["same_situation"] and replay["same_archive"])
        for role,row in replay["runs"].items():
            self.assertEqual(row["image"],bench.IMAGES[role])
            self.assertEqual(row["messages"],sample["messages"])
            self.assertEqual(len(row["messages"]),1)
            self.assertEqual(Decimal(row["result"]["situation"]["progress"]),0)
        a,b = replay["runs"]["A"],replay["runs"]["L"]
        for key in ("result","error_log","global_count","paused"):
            self.assertEqual(a[key],b[key])

    def test_idle_updates_and_entry_counts_use_separate_processes(self):
        report = json.loads((bench.HERE.parent/"evidence/v30d/idle-coverage.json").read_bytes())
        for name in ("ui2310","year2310"):
            for row in self.data["scenarios"][name]["runs"]:
                idle = report["untraced"][row["tag"]]
                self.assertEqual(row["settings"],report["timing_settings"])
                self.assertEqual(row["metrics"]["idle_ms"],idle["mean_ms"])
                self.assertEqual(idle["sum_ms"],sum(int(ms)*n for ms,n in idle["histogram"].items()))
                self.assertEqual(row["frames"]["idle"],sum(idle["histogram"].values()))
        for label,diagnostic in report["diagnostics"].items():
            self.assertEqual(diagnostic["image"],bench.IMAGES[label])
            self.assertNotIn(diagnostic["tag"],report["untraced"])
            for name,window in diagnostic["windows"].items():
                self.assertGreater(window["loops"],0)
                self.assertEqual(window["entries"],dict.fromkeys(report["offsets"],int(name=="running")))
