"""Recompute all pairs and both observed classes from the closed route trial."""
from collections import Counter
from itertools import combinations
from unittest import TestCase

from .test_route2311 import load


class Classes(TestCase):
    def test_group_rule(self):
        data=load("route2311b")
        board=data["board"]
        self.assertTrue(board["endpoints"])
        rows=board["rows"]
        self.assertEqual([r["tag"][4:] for r in rows],["RA1","O1","O2","RA2","O3","RA3","RA4","O4"])
        self.assertEqual(board["groups"]["both"],True)
        self.assertEqual({r["positive"] for r in rows[:4] if r["role"]=="O"},{True})
        for k in ("O","RA"):
            self.assertEqual({r["positive"] for r in rows if r["role"]==k},{True,False})
        for r in rows:
            self.assertTrue(r["route"]["targets_recorded"])
            self.assertEqual(r["route"]["others"],0)
            self.assertEqual((r["route"]["queries"],r["route"]["predicted"]),(120,112))
            for stamp in r["calendar"].values():
                self.assertEqual(len(stamp["positions"]),2)
            self.assertEqual(r["ticks"],3598)
        self.assertEqual(sum(r["controller_rows"] for r in rows),3*250762+5*250882)
        self.assertTrue(board["groups"]["predictions_hold"])

    def test_no_collapsing_at_year_end(self):
        data=load("route2311b")
        seen=load("route2311")
        earlier={r["history"] for r in seen["rows"][:3]}
        self.assertEqual(set(data["complete"]),earlier)
        self.assertNotIn(seen["rows"][3]["history"],data["complete"])
        by={r["tag"]:r for r in data["board"]["rows"]}
        for name,v in data["complete"].items():
            self.assertEqual(v["tags"],[k for k,p in by.items() if p["history"]==name])
            for day in ("2311.01.01","autosave_2311.07.01","autosave_2312.01.01","2312.01.01"):
                self.assertEqual(v["protected"][day].keys(),{"meta","gamestate"})
        self.assertEqual([p["labels"] for p in data["pairs"]],[list(x) for x in combinations(by,2)])
        self.assertEqual(Counter(p["trajectory"] for p in data["pairs"]),{True:13,False:15})
        for p in data["pairs"]:
            a,b=[by[t] for t in p["labels"]]
            same=a["positive"]==b["positive"]
            self.assertEqual(a["history"]==b["history"],same)
            self.assertEqual(a["route"]["file"]==b["route"]["file"],same)
            self.assertEqual(p["trajectory"],same)
            self.assertEqual(p["same_window"],same)
            self.assertTrue(p["inputs"])
            self.assertEqual(p["fields"]["endpoints"],120)
            self.assertEqual(p["fields"]["unpaired"],0)
            self.assertEqual(p["fields"]["changes"],{} if same else {"positive":120,"systems":74})
            self.assertEqual(p["known_different"],0 if same else 70)
            self.assertEqual(p["known_equal"],112-p["known_different"])
            self.assertEqual(sum(e["changed"] for e in p["other"]),0 if same else 4)
            self.assertEqual(len(p["other"]),p["unknown"])
            self.assertEqual(p["unknown"],8)
