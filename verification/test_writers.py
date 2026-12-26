"""Consistency checks for launch-through-save observations, without private files."""
from collections import Counter
import json
from pathlib import Path
from statistics import median
import unittest

from . import marker_litmus

from patcher import ORIGINAL, RELEASE


DATA = Path(__file__).resolve().parents[1]/"evidence"


class WriterEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((DATA/"writers.json").read_text())

    def test_pairs(self):
        release = json.loads((DATA/"linux.json").read_text())
        latest = json.loads((DATA/"quality.json").read_text())
        cases = {"2200.01.01":(release["opening"]["input_sha256"],93),
                 "2274.03.07":(latest["input_sha256"],735),
                 "2310.03.25":(release["manual_save_sha256"],2951)}
        seen = set()
        total = 0
        for sample in self.report["comparisons"]:
            date,group = sample["start"],sample["group"]
            self.assertNotIn((date,group),seen)
            seen.add((date,group))
            digest,expected_load = cases[date]
            self.assertEqual(sample["input_sha256"],digest)
            changed_time = date=="2310.03.25" and group==5
            self.assertEqual(sample["same_events"],not changed_time)
            self.assertTrue(sample["same_fields"])
            self.assertEqual(sample["first_difference"],17 if changed_time else None)
            self.assertFalse(sample["same_simulation"])
            self.assertFalse(sample["same_annual"])
            a,b = sample["runs"]
            self.assertEqual((a["image"],b["image"]),(ORIGINAL,RELEASE))
            self.assertNotEqual(a["tick_sha256"],b["tick_sha256"])
            self.assertNotEqual(a["annual"],b["annual"])
            total += a["events"]
            for key in ("events","ticks","counts","recorded_stacks","fields"):
                self.assertEqual(a[key],b[key])
            self.assertEqual(a["sequence_sha256"]==b["sequence_sha256"],not changed_time)
            if changed_time:
                for result,t in ((a,2164),(b,2464)):
                    self.assertEqual(result["selected"],[dict(phase="advance",after_ticks=t,role="main",
                                     pc="0xd4f4f6",count=47443,words=[0x20000103]*3)])
            else:
                self.assertEqual(a["selected"],b["selected"])
            self.assertEqual(a["ticks"],3600-sample["phase"])
            counts = a["counts"]
            stages = {"startup"} if group!=5 else set()
            if group==0 or group==5 and date!="2200.01.01":
                stages.add("load")
            if group in (5,6) and date=="2310.03.25":
                stages.add("advance")
            self.assertEqual(set(counts),stages)
            for stage,sites in counts.items():
                for addr,threads in sites.items():
                    self.assertIn(addr,self.report["groups"][group])
                    self.assertEqual(set(threads),{"other" if stage=="load" else "main"})
            self.assertEqual(a["events"],sum(row["hits"] for sites in counts.values()
                             for threads in sites.values() for row in threads.values()))
            startup = counts.get("startup",{})
            if group==0:
                self.assertEqual(startup["0xea2f94"]["main"]["hits"],47445)
                self.assertEqual(startup["0xe9e7d4"]["main"]["identical"],387)
                self.assertEqual(startup["0xa25bef"]["main"],
                                 dict(hits=35994,changed=2237,set=2237,other_bits=2237,identical=33757))
                self.assertEqual(counts["load"]["0xa25bef"]["other"],
                                 dict(hits=expected_load,identical=expected_load))
            elif group==1:
                self.assertNotIn("0xea5e17",startup)
            elif group==3:
                self.assertEqual(startup["0xea5e0c"]["main"],dict(hits=2343,skipped=2343))
                for pc in ("0xa37d66","0xa380f9"):
                    self.assertEqual(startup[pc]["main"],dict(hits=1,hit=1))
            elif group in (4,6):
                for pc in self.report["groups"][group]:
                    if pc=="0xd50580":
                        self.assertNotIn(pc,startup)
                        continue
                    self.assertEqual(startup[pc]["main"],dict(hits=1,changed=1,other_bits=1))
            elif group==5 and counts:
                self.assertEqual(set(counts["load"]),{"0xd4d42c"})
                self.assertEqual(counts["load"]["0xd4d42c"]["other"]["would_clear"],3)
        self.assertEqual(seen,{(date,k) for date in cases for k in range(7)})
        self.assertEqual(total,265791)

    def test_observed_call_edges(self):
        edges = self.report["edges"]
        self.assertEqual(Counter(e["kind"] for e in edges),
                         {"direct":55,"indirect":42,"indirect_after_helper":3,"direct_after_adjustment":1})
        by_return = {}
        for e in edges:
            self.assertLess(int(e["pc"],16),int(e["resume"],16))
            if e["kind"]=="direct":
                self.assertEqual(e["observed"],e["operand"])
            elif e["kind"]=="indirect_after_helper":
                self.assertEqual(e["operand"],"0x3552e20")
                self.assertIn(e["observed"],("0x354f200","0xc4d6e0"))
            by_return.setdefault(e["resume"],set()).add(e["observed"])
        stacks = self.report["stacks"]
        used = set()
        for sample in self.report["comparisons"]:
            for run in sample["runs"]:
                for row in run["recorded_stacks"]:
                    path = stacks[row["stack"]]
                    used.add(row["stack"])
                    self.assertEqual(path[0],row["pc"])
                    for ret in path[1:]:
                        self.assertIn(ret,by_return)
        self.assertEqual(used,set(range(19)))
        self.assertEqual(len(stacks),19)
        self.assertEqual(set(by_return),{r for s in stacks for r in s[1:]})

    def test_displacement_and_reconstruction(self):
        scan = json.loads((DATA/"fixed-scan.json").read_text())
        self.assertEqual((scan["routines"],len(scan["unresolved"])),(1014,15))
        self.assertEqual(Counter(d["row"] for d in scan["confirmed"]),
                         {34:1,41:1,51:1,234:1,604:1,597:4,598:4,599:4})
        records = json.loads((DATA/"writer-replay.json").read_text())
        self.assertEqual(len(records),6)
        for left,right in zip(records[::2],records[1::2],strict=True):
            self.assertTrue(left["name"].endswith("O"))
            self.assertEqual(left["name"][:-1]+"V",right["name"])
            for record in (left,right):
                self.assertEqual(record["rows"],47443)
                self.assertEqual(record["events"],sum(record["groups"].values()))
                self.assertEqual([r["row"] for r in record["older_scan_disconnected"]],
                                 [34,41,51,234,604])
                self.assertEqual(record["older_scan_other_mismatches"],
                                 [] if record["name"].startswith("Open") else [597,598,599])
                self.assertEqual(record["groups"].get("5",0),
                    3*next(run["events"]-len(run["selected"]) for sample in self.report["comparisons"]
                           for run in sample["runs"] if run["name"]=="writer"+record["name"]+"5"))
            for key in ("events","groups","order_sha256","flags_sha256"):
                self.assertEqual(left[key],right[key])

    def test_buffer_model(self):
        report = json.loads((DATA/"marker-litmus.json").read_text())
        self.assertEqual(report,marker_litmus.study())
        self.assertEqual(len(report),16)
        for case in report:
            contested = case["buffered"] and case["competing_byte"] and case["initial"]=="0x20000000"
            self.assertEqual(bool(case["original_only"]),contested)
            self.assertEqual(bool(case["release_only"]),contested and case["fence"])

    def test_two_site_control(self):
        report = json.loads((DATA/"marker-ablation.json").read_text())
        info = report["program"]
        self.assertEqual(info["baseline"],RELEASE)
        self.assertEqual(info["removed"],["mark_merge","mark_scale"])
        self.assertEqual((info["retained_sites"],info["common_page_bytes"],info["removed_tail_bytes"]),
                         (33,3828,109))
        self.assertEqual(set(report["scenarios"]),{"Open","Latest","Mid"})
        for scene,row in report["scenarios"].items():
            v9,alt = row["images"]
            self.assertEqual((v9,alt),(RELEASE,info["experimental"]))
            self.assertEqual([r["image"] for r in row["runs"]],[v9,alt,alt,v9])
            a,b,c,d = (r["metrics"]["year_s"] for r in row["runs"])
            stats = row["metrics"]["year_s"]
            self.assertEqual((stats["original"],stats["patched"]),(median([a,d]),median([b,c])))
            self.assertAlmostEqual(stats["speed_percent"],100*((a+d)/(b+c)-1))
            for measured,ratio in zip(stats["paired_speed_percent"],(a/b,d/c),strict=True):
                self.assertAlmostEqual(measured,100*(ratio-1))
            if scene=="Latest":
                self.assertEqual([r["description"]["choices"] for r in row["runs"]],[1,3,3,1])

    def test_command_and_later_clears(self):
        experiment = json.loads((DATA/"ideology.json").read_text())
        control,opened,recent,late = experiment["comparisons"]
        for sample,delta in zip(experiment["comparisons"],(0,11,1,3),strict=True):
            self.assertEqual(sample["images"],[ORIGINAL,RELEASE])
            self.assertEqual(sample["count_after"]-sample["count_before"],delta)
            self.assertEqual(sample["command_entered"],bool(delta))
            self.assertEqual(sample["trace"]["ticks"],3600 if sample["date"]=="2200.01.01" else 3594)
            self.assertEqual(len(sample["matching_autosaves"]),2)
            self.assertEqual(*sample["autosaves"])
            self.assertEqual(sample["cleared"],delta==11)
            if delta:
                self.assertEqual(sample["path"][0]["pc"],"0x1dcd4a0")
        self.assertFalse(control["path"])
        self.assertEqual(control["after"],opened["before"])
        self.assertEqual(opened["before"],[0x20000107]*3)
        self.assertEqual(opened["after"],[0x20000103]*3)
        self.assertEqual(opened["path"][1]["pc"],"0xd50580")
        for sample in (recent,late):
            self.assertEqual(sample["before"],sample["after"])
            self.assertEqual(sample["after"],opened["after"])
        self.assertEqual([r["after_ticks"] for r in late["advance"]],[1864,2164,2464])
        self.assertEqual([r["pc"] for r in late["advance"]],["0xd50580","0xd4f4f6","0xd50580"])

    def test_address_observations(self):
        studies = json.loads((DATA/"access.json").read_text())
        self.assertEqual(len(studies),3)
        self.assertEqual(sum(r["events"] for s in studies for r in s["runs"]),1116313)
        for study,repeats,after in zip(studies,(1,11,17),(0,3757,15063),strict=True):
            left,right = study["runs"]
            self.assertEqual((left["image"],right["image"]),(ORIGINAL,RELEASE))
            self.assertTrue(study["same_changes"] and study["same_fields"])
            self.assertEqual(left["changes"],right["changes"])
            self.assertEqual(left["fields"],right["fields"])
            self.assertFalse(study["same_observed_sequence"])
            self.assertEqual(study["same_ticks"],repeats==1)
            self.assertEqual(study["same_annual"],repeats==1)
            for row in (left,right):
                self.assertEqual(row["events"],sum(row["sites"].values()))
                self.assertEqual(row["events"],sum(sum(r.values()) for r in row["counts"].values()))
                self.assertEqual([step["index"] for step in row["changes"]],[597,598,599])
                for i,step in enumerate(row["changes"],1):
                    self.assertEqual(step["words"],[0x20000103]*i+[0x20000107]*(3-i))
                win = row["windows"][0]
                self.assertEqual(win["phase"],"command" if repeats==1 else "load")
                self.assertEqual(win["clears"],repeats*3)
                self.assertEqual(win["markers_between"],0)
                self.assertEqual(win["markers_before"],3 if repeats==1 else 0)
                self.assertEqual(win["markers_after"],after)
                for phase in row["counts"].values():
                    self.assertTrue({"merge_write","scale_write"}.isdisjoint(phase))
                if repeats==17:
                    clears = row["advance_clears"]
                    self.assertEqual([x["index"] for x in clears],[597,598,599]*3)
                    self.assertEqual([x["after_ticks"] for x in clears if x["pc"]=="0xd4f4f6"],
                                     [2464 if row is left else 2164])
                    for k in range(0,9,3):
                        self.assertEqual(clears[k+2]["event"],clears[k]["event"]+2)

    def test_stock_repetitions(self):
        control = json.loads((DATA/"writer-controls.json").read_text())
        runs = control["runs"]
        self.assertEqual([r["image"] for r in runs],[ORIGINAL,RELEASE,ORIGINAL,ORIGINAL])
        self.assertEqual([r["selected"][0]["after_ticks"] for r in runs],[2164,2464,2464,2164])
        self.assertEqual(len(set(r["without_tick_offsets"] for r in runs)),1)
        self.assertEqual(runs[0]["sequence_sha256"],runs[3]["sequence_sha256"])
        self.assertEqual(runs[1]["sequence_sha256"],runs[2]["sequence_sha256"])
        self.assertEqual(len(control["pairs"]),6)
        self.assertEqual(sum(p["same_ordered_events"] for p in control["pairs"]),2)
        for pair in control["pairs"]:
            self.assertIn(pair["first_tick_difference"],(8,38))
            self.assertFalse(pair["same_annual"])
        self.assertFalse(control["extra_stacks"] or control["extra_edges"])

    def test_address_sources_and_extents(self):
        scan = json.loads((DATA/"fixed-scan.json").read_text())
        proof = json.loads((DATA/"writer-origin.json").read_text())
        self.assertEqual(proof["routines"],41)
        self.assertEqual([row["pc"] for row in proof["sites"]],[row["pc"] for row in scan["unresolved"]])
        sites,calls = Counter(),Counter()
        seen = set()
        for row in proof["sites"]:
            root, = row["source"]["roots"]
            sites[root[0]] += 1
            if root[0]=="parameter":
                self.assertEqual(root[1:],[row["function"],"rdi"])
                self.assertIsNone(row["interval"])
            else:
                self.assertEqual(row["interval"],dict(storage="heap",size=696,begin=520,end=528))
            for edge in row["direct_calls"]:
                self.assertNotIn(edge["call"],seen)
                seen.add(edge["call"])
                bound = edge["interval"]
                if bound is None:
                    calls["unknown"] += 1
                    continue
                kind,_,disp = edge["roots"][0]
                expected = row["displacement"]
                if kind=="frame":
                    expected += bound["size"]+40+disp
                elif kind=="stack":
                    expected += disp
                else:
                    self.assertEqual(kind,"new")
                    self.assertEqual(bound["size"],728)
                self.assertEqual(bound["begin"],expected)
                self.assertGreaterEqual(expected,0)
                self.assertEqual(bound["end"],expected+row["width"])
                self.assertLessEqual(bound["end"],bound["size"])
                calls[bound["storage"]] += 1
        self.assertEqual(sites,proof["origins"])
        self.assertEqual(sites,{"parameter":13,"new":2})
        self.assertEqual(calls,proof["direct_calls"])
        self.assertEqual(calls,{"stack":8,"heap":1,"unknown":21})
