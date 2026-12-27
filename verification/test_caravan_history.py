"""Recheck the public numeric controls and reject a dropped or shifted arrival."""
import unittest
from collections import Counter
from unittest.mock import patch
from . import caravan_history as history

from .caravan_history import (EVIDENCE, JAN, MARCH, ORIGINAL, OUTPUT, check_order, detours,
                              digest, load)


class Caravan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=load(OUTPUT)
        cls.panel=cls.data["panel"]

    def test_cohort(self):
        tags=self.data["original"]
        self.assertEqual(len(set(tags)),96)
        self.assertTrue(all(self.panel[tag]["image"]==ORIGINAL for tag in tags))
        counts=Counter()
        for tag,row in self.panel.items():
            self.assertEqual(check_order(row["events"],row["march"],MARCH),row["phase"])
            self.assertEqual(row["events"][0],"2310.08.24")
            if tag in tags:
                counts[row["workers"],len(row["events"])]+=1
        self.assertEqual(counts,{(1,1):50,(1,2):22,(0,1):24})
        self.assertEqual(min((self.panel[t]["events"][1],t) for t in tags if
                        len(self.panel[t]["events"])>1),("2310.11.29","ay9Y02O"))

    def test_unmatched(self):
        prior=load(EVIDENCE/"v28m-counter-events.json")
        self.assertEqual(self.data["events"],digest(prior))
        a,m=self.panel["eq25dA"],self.panel["eq25dM"]
        self.assertEqual(m["events"],a["events"]+["2310.09.23"])
        self.assertEqual([x["march"]["target"] for x in (a,m)],[2057,3251])
        self.assertTrue(all(x["first_input"][0]>831862 for x in (a,m)))
        with self.assertRaises(ValueError):
            check_order(a["events"],m["march"],MARCH)
        for rows in ([("2310.8.24",1822)], [("2310.8.24",k) for k in (1822,1853,1825)],
                     [("2310.8.24",1822),("2310.8.25",1825),("2310.8.25",1853)]):
            with self.assertRaises(ValueError):
                detours(rows)

    def test_past_order_insufficient(self):
        a,b=self.panel["wt25yb"],self.panel["eq25m2310A2"]
        self.assertEqual(a["jan"]["fleet"],b["jan"]["fleet"])
        self.assertEqual(a["jan"]["target"],5051)
        self.assertEqual(a["events"],b["events"])
        self.assertEqual(a["events"][-1],"2311.03.10")
        self.assertEqual([x["march"]["target"] for x in (a,b)],[4722,1059])
        c=self.panel["accessMidO"]
        self.assertEqual(c["march"]["prior_orbit"],c["jan"]["target"])
        self.assertEqual(c["march"]["target"],126)
        self.assertEqual(c["phase"],"same_day_no_active_order")
        with self.assertRaises(ValueError):
            check_order(c["events"],c["march"],JAN)

    def test_clock(self):
        old=load(EVIDENCE/"v28m-clock.json")
        self.assertEqual(self.data["clock"],digest(old))
        controls=self.data["inputs"]
        self.assertEqual((controls["request"],controls["step"]),(27,1028))
        self.assertEqual(controls["first_global"],[831814,4,652602816,652602810])
        self.assertEqual([y-x for i,x,y in controls["arrival"]],[1]*10)
        for k,target in (("N",4687),("O",1205)):
            group=controls["groups"][k]
            tags=[group["source"],*group["tags"]]
            self.assertEqual(len(set(tags)),5)
            ref=self.panel[tags[0]]
            for t in tags:
                state=self.panel[t]
                self.assertEqual(state["events"],["2310.08.24"])
                for label in ("jul","jan","march"):
                    self.assertEqual(state[label],ref[label])
                    self.assertEqual(state[label]["target"],566 if label=="jul" else target)
            self.assertEqual(group["ticks"],old["predicates"][k]["stock"]["ticks"])
        for bound in self.data["drop"].values():
            self.assertTrue(all(bound[k]==0 for k in ("831787","831833","831862")))
        self.assertEqual(self.data["drop"]["N/eq25dM"]["831900"],0)
        self.assertEqual(self.data["drop"]["eq25dA/eq25dM"]["831900"],14989)

    def test_synthetic_probe_rejects_second_early_arrival(self):
        tag="syntheticProbe"
        initial=dict(day=831684,date="2310.03.25",tick=6,run_active=False)
        files={"identity.json":dict(save="s",arguments=["-loadrandomseed"],image=ORIGINAL,tick_trace=False),
               "v28m-m2310.json":dict(save="s",start=digest(initial)),"caravan-history.json":self.data}
        for i,d in enumerate(("2310.03.25","2310.08.25","2310.09.25")):
            files[f"options{i:02d}.json"]=dict(ai=1,workers=1)
            files[f"year{i:02d}.json"]=dict(initial,date=d)
        with patch.object(history,"load",side_effect=lambda path:files[path.name]), \
                patch.object(history,"snapshot",side_effect=lambda _,d:dict(
                    orders=[45,44] if d=="2310.08.25" else [46,45])), \
                patch.object(history,"branch",return_value=["2310.08.24","2310.09.23"]) as route:
            self.assertTrue(history.local_probe(tag)["match_dates"])
            route.return_value=["2310.08.24","2310.08.25"]
            with self.assertRaises(ValueError):
                history.local_probe(tag)
            with self.assertRaises(ValueError):
                history.local_probe("../other")
