"""Check the published counts and input identities without the private campaigns."""
from itertools import combinations
import json
from pathlib import Path
import unittest

from patcher import AUDIT, ORIGINAL, PREVIOUS, RELEASE
from patcher.build import SITES

HERE = Path(__file__).resolve().parents[1] / "evidence"


class TestEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "linux.json").read_text())
        cls.previous = json.loads((HERE / "linux-v8.json").read_text())

    def test_release_identity(self):
        self.assertEqual(self.report["sha256"], RELEASE)
        self.assertEqual(self.previous["sha256"], PREVIOUS)
        for key in ("original", "build", "manual_save_sha256"):
            self.assertEqual(self.previous[key], self.report[key])
        self.assertEqual(self.report["original"], ORIGINAL)
        self.assertEqual(self.report["dual_execution"]["image"], AUDIT)
        self.assertEqual(len({ORIGINAL, PREVIOUS, RELEASE, AUDIT}), 4)

    def test_control(self):
        result = self.report["ten_years"]
        self.assertEqual(result["ticks"], 36000)
        self.assertEqual(result["controllers"], 2509980)
        self.assertEqual(result["sha256"], self.previous["ten_years"]["sha256"])
        years = result["annual_saves"]
        self.assertEqual(len(years), 10)
        self.assertEqual(years, self.previous["ten_years"]["annual_saves"])
        for i, row in enumerate(years, 1):
            self.assertEqual(row["date"], f"{2310+i}.03.25")
            self.assertEqual(row["tick"], 6 if i == 10 else 0)
            for name in ("gamestate", "meta"):
                self.assertRegex(row[name], "^[0-9a-f]{64}$")
        self.assertEqual(self.report["normal_ai"]["end_date"], years[-1]["date"])
        self.assertEqual(self.report["normal_ai"]["tick"], years[-1]["tick"])

    def test_profile_totals(self):
        runs = json.loads((HERE / "profile.json").read_text())
        self.assertEqual([row["image"] for row in runs], [PREVIOUS, RELEASE])
        for row in runs:
            self.assertEqual(row["input"], self.report["manual_save_sha256"])
            self.assertEqual((row["period_ns"], row["lost"], row["events"]), (503000, 0, 1))
            self.assertEqual(sum(row["all_counts"].values()), row["total"])
            self.assertEqual(sum(row["main_counts"].values()), row["main"])
            for name, count in row["main_counts"].items():
                self.assertLessEqual(count, row["all_counts"][name])

    def test_serial_ai_histories(self):
        batches = json.loads((HERE / "serial-ai.json").read_text())["batches"]
        images = {"stock": ORIGINAL, "release": RELEASE, "audit": AUDIT}
        inputs = {"2200.01.01": self.report["opening"]["input_sha256"],
                  "2310.03.25": self.report["manual_save_sha256"],
                  "2320.03.25": self.report["reload"]["candidate_reads_stock"]["input_sha256"]}
        self.assertEqual([b["ticks"] for b in batches], [10800, 36000, 10794, 3594])
        self.assertEqual([len(b["runs"]) for b in batches], [3, 6, 3, 3])
        for b in batches:
            self.assertEqual(b["input_sha256"], inputs[b["start"]])
            self.assertEqual((b["ai"], b["workers"]), (True, False))
            self.assertFalse(b["unmatched_nonstock"])
            runs = {r["name"]: r for r in b["runs"]}
            self.assertCountEqual([k for g in b["classes"] for k in g], list(runs))
            self.assertEqual([p["runs"] for p in b["pairs"]], list(map(list, combinations(runs,2))))
            for r in runs.values():
                self.assertEqual(r["image"], images[r["role"]])
                self.assertEqual(len(r["annual"])*3600, b["ticks"]+b["start_tick"])
            for pair in b["pairs"]:
                x, y = pair["runs"]
                keys = ("tick_sha256","annual","actions_sha256","errors_sha256",
                        "events_sha256","decisions_sha256")
                self.assertEqual(pair["equal"], all(runs[x][k]==runs[y][k] for k in keys))
                self.assertEqual(pair["equal"], any(x in g and y in g for g in b["classes"]))
                self.assertEqual(pair["first"] is None, pair["changes"]==0)
            checked = set()
            for match in b["exact"]:
                self.assertIn(match["names"], b["classes"])
                self.assertIn("stock", match["roles"])
                self.assertEqual(match["synchronous"]["ticks"], b["ticks"])
                for name, role in zip(match["names"],match["roles"],strict=True):
                    r = runs[name]
                    self.assertEqual(role, r["role"])
                    self.assertEqual(match["synchronous"]["sha256"], r["tick_sha256"])
                    self.assertEqual(match["synchronous"]["controllers"], r["controllers"])
                    self.assertEqual([a["archive"] for a in match["annual"]],
                                     [a["archive"] for a in r["annual"]])
                    checked.add(name)
            self.assertTrue(all(k in checked or r["role"]=="stock" for k,r in runs.items()))
        # Both histories occur on the original. Preserve all nine
        # cross-history mismatches, including original vs original.
        decade = batches[1]
        different = [p for p in decade["pairs"] if not p["equal"]]
        self.assertEqual(len(different), 9)
        self.assertEqual({p["first"]["index"] for p in different}, {1984})
        audit, = [r for r in decade["runs"] if r["role"]=="audit"]
        counts = audit["site_counts"]
        self.assertEqual(counts.keys(), SITES.keys())
        self.assertEqual({k for k,(a,b,_) in counts.items() if a+b==0},
                         {"rarity","cap_de","cap_179"})
        self.assertTrue(all(f==0 and min(a,b)>=0 for a,b,f in counts.values()))
        self.assertEqual(sum(a+b for a,b,_ in counts.values()), audit["checks"])
        self.assertEqual(audit["checks"], 4_149_043_761)

    def test_comparison_totals(self):
        result = self.report["dual_execution"]
        self.assertEqual(result["site_counts"].keys(), SITES.keys())
        total = 0
        for name, (hits, misses, failures) in result["site_counts"].items():
            self.assertGreaterEqual(min(hits, misses), 0)
            self.assertGreater(hits + misses, 0, name)
            self.assertEqual(failures, 0, name)
            total += hits + misses
        self.assertEqual(total, result["checks"])

    def test_supplemental_runs(self):
        dock = self.report["dock"]
        self.assertEqual((dock["count"], dock["draws"], dock["synchronous"]["ticks"]),
                         (51, 102, 3594))
        fields = self.report["fields"]
        self.assertEqual(fields["gamestate"], self.report["ten_years"]["annual_saves"][0]["gamestate"])
        classes = fields["trigger_index"]
        self.assertEqual((classes["read_only_tables"], classes["bytes"]), (122, 1024))
        self.assertRegex(classes["relocated_pairs_sha256"], "^[0-9a-f]{64}$")
        entries = fields["static_entries"]
        self.assertEqual(entries["validity"], {"0x118e730": entries["count"]})
        self.assertEqual(entries["null_validity"], "0xa34fe0")
        self.assertRegex(entries["ordered_fields_sha256"], "^[0-9a-f]{64}$")
        opening = self.report["opening"]
        self.assertNotEqual(opening["input_sha256"], self.report["manual_save_sha256"])
        self.assertEqual(opening["ticks"], 3600)
        self.assertEqual(opening["normal_ai"]["failures"], 0)
        for key in ("stock_reads_candidate", "candidate_reads_stock"):
            row = self.report["reload"][key]
            self.assertEqual(row["date"], self.report["normal_ai"]["end_date"])
            self.assertGreater(row["continued_to"], row["date"])

    def test_backtraces(self):
        fields = self.report["fields"]
        for row in (fields, fields["stock_stacks"]):
            self.assertEqual(row["stack_samples"], 720)
            self.assertEqual(row["game_reached_entry"], row["game_samples"])
            self.assertEqual(row["unresolved_external"] + row["reached_entry"], 720)
            self.assertGreaterEqual(row["reached_entry"], row["game_reached_entry"])
        for section in ("tail", "extra_page"):
            self.assertGreater(fields["unwound"][section]["samples"], 0)
            self.assertGreaterEqual(fields["unwound"][section]["min_depth"], 4)
        for version in ("candidate", "stock"):
            row = self.report["stacks"][version]
            self.assertEqual(row["stack_samples"], 4096)
            self.assertGreater(row["game_samples"], 0)
            self.assertEqual(row["game_reached_entry"], row["game_samples"])
            self.assertGreaterEqual(row["reached_entry"], row["game_reached_entry"])
            self.assertEqual(row["unresolved_external"] + row["reached_entry"], 4096)
            self.assertEqual(sum(row["incomplete_by_module"].values()), row["unresolved_external"])
            self.assertEqual(sum(row["stops"].values()), row["unresolved_external"])

    def test_diagnostic_replays(self):
        sources = {r["source"] for r in self.report["stock_diagnostics"]}
        self.assertEqual(sources, {"eventscope.cpp:3491", "eventtarget.cpp:4139"})
        body = self.report["mirror_body"]
        self.assertEqual(body["command"], "event astral_rift.1699 16777225")
        self.assertEqual(body["draws"], 59)
        self.assertNotEqual(body["normal_line_sha256"], body["direct_line_sha256"])
        self.assertEqual(set(body["archive"]), {"gamestate", "meta"})
