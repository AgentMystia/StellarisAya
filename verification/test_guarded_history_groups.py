"""Pin entire yearly observations, with no per-field rematching."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from benchmarks.guarded_years import ORDER,VISIBLE,summarize

ROOT=Path(__file__).resolve().parents[1]


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


class HistoryGroups(unittest.TestCase):
    def compare(self,code):
        annual=json.loads((ROOT/f"benchmarks/v25g-{code}.json").read_bytes())
        seen=json.loads((ROOT/f"evidence/v25g-{code}-forks.json").read_bytes())
        self.assertEqual(seen["screen"],digest(annual))
        self.assertEqual(tuple(seen["order"]),ORDER)
        self.assertEqual(summarize(annual),annual["summary"])
        groups={}
        for row in annual["runs"]:
            label=row["label"]
            identity=digest({k:row[k] for k in VISIBLE})
            groups.setdefault(identity,[]).append(label)
            snap=seen["archives"][row["end"]["date"]]
            for key,item in row["end"]["archive"].items():
                self.assertEqual(snap["entries"][label][key],item["sha256"])
            self.assertEqual(snap["position"][label]["count"],row["end"]["count"])
        self.assertEqual(groups,seen["groups"])
        self.assertEqual(annual["summary"]["behavior"]["against_original"],dict(G=[[],[]],R=[[],[]]))
        self.assertEqual(seen["separation"]["insufficient"],[])
        return annual["summary"],seen

    def test_equal_six(self):
        values,j=self.compare("y2307")
        self.assertEqual(list(j["groups"].values()),[list(ORDER)])
        self.assertIsNone(j["separation"]["first"])
        self.assertEqual(values["A"]["seconds"]["matched_direction"],"faster")
        self.assertEqual(values["R"]["seconds"]["matched_direction"],"slower")

    def test_two_branches(self):
        values,j=self.compare("y2311")
        self.assertEqual(list(j["groups"].values()),[list(ORDER[:3]),list(ORDER[3:])])
        self.assertEqual(values["A"]["seconds"]["matched_direction"],"mixed")
        self.assertEqual(values["R"]["seconds"]["matched_direction"],"slower")
        july=j["archives"]["autosave_2311.07.01"]
        year=j["archives"]["2312.01.01"]
        for data,offset,n in ((july,9701,54),(year,-84494,65)):
            self.assertEqual(data["position"]["G2"]["count"]-data["position"]["A1"]["count"],offset)
            delta=data["against_first"]["G2"]
            self.assertTrue(delta["meta"]["equal"])
            self.assertEqual(delta["gamestate"]["first_byte"],394590)
            self.assertEqual(delta["gamestate"]["first_labels"],["species_db"]*2)
            self.assertEqual(delta["gamestate"]["first_keys"],["portrait"]*2)
            self.assertEqual(len(delta["gamestate"]["changed"]),n)
        self.assertEqual(j["effects"]["G2"]["shared"],4)
        self.assertEqual(j["checkpoint"]["G2"]["different"],23)
        split=j["separation"]
        self.assertEqual(split["by_pair"]["A1/A2"],dict(day=832190,gap=2660))
        self.assertEqual(split["largest"]["day"],832306)
        low,high=split["largest"]["connected"]
        self.assertEqual(high["lower"]-low["upper"],56102)
