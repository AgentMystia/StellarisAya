"""Check all steps and all published same-address parent measurements."""
import copy
from collections import Counter
import json
from pathlib import Path
import unittest

from benchmarks import word_steps as bench
from patcher import ORIGINAL, V24T
from . import word_update


ROOT=Path(__file__).resolve().parents[1]


def recorded():
    return json.loads((ROOT/"benchmarks/word_steps.json").read_bytes())


class MatchingSteps(unittest.TestCase):
    def test_full_content_years(self):
        m=json.loads((ROOT/"evidence/v24t-control.json").read_bytes())
        base=json.loads((ROOT/"evidence/v24-control.json").read_bytes())
        for k in ("host","local","controllers","settings","paused","date","tick","script"):
            self.assertEqual(m["dlc"][k],base["dlc"][k])
        self.assertEqual(set(m["T"]),set(base["K"]))
        ticks=records=0
        for date,row in m["T"].items():
            a,t=row["runs"]
            self.assertEqual(a,base["K"][date]["runs"][0])
            self.assertEqual(row["images"],{ORIGINAL:"B",V24T:"C"})
            self.assertEqual(t,a|dict(tag="eq07s"+date[:4]+"T",role="C"))
            self.assertTrue(row["same_history"])
            comparison,=row["pairs"]
            self.assertTrue(comparison["observations_equal"])
            self.assertEqual(comparison["synchronous"],base["K"][date]["pairs"][0]["synchronous"])
            self.assertEqual(row.get("trade_input"),base["K"][date].get("trade_input"))
            ticks+=comparison["synchronous"]["ticks"]
            records+=t["controller_records"]
        self.assertEqual((ticks,records),(14382,932070))

    def test_all_worker_pairs_and_rejoined_ticks(self):
        m=json.loads((ROOT/"evidence/v24t-workers.json").read_bytes())
        c=json.loads((ROOT/"evidence/v24t-control.json").read_bytes())
        self.assertEqual(m["content"],c["dlc"]["host"])
        self.assertEqual([x["image"] for x in m["runs"]],[ORIGINAL,V24T,V24T,ORIGINAL])
        self.assertEqual([x["tag"][5:] for x in m["runs"]],["A1","T1","T2","A2"])
        self.assertEqual([x["change"] for x in m["runs"]],[56,57,56,56])
        self.assertEqual([x["global_count"] for x in m["runs"]],[8534994,8535768,8534504,8534560])
        for name in ("history","ticks","game","autosaves"):
            self.assertEqual(len({r[name] for r in m["runs"]}),4)
        for r in m["runs"]:
            a,b=r["control_ticks"][1:3]
            self.assertEqual([a["index"],b["index"]],[233,234])
            self.assertEqual([a["global_count"],b["global_count"]],[2469388,2471042])
            self.assertEqual([a["country"][0],b["country"][0]],[16777626,16777626+r["change"]])
        firsts=[(244,304),(234,304),(234,1774),(544,1794),(244,304),(234,304)]
        pairs={frozenset(row["tags"]) for row in m["pairs"]}
        self.assertEqual(len(pairs),6)
        for p,(first,world) in zip(m["pairs"],firsts,strict=True):
            self.assertFalse(p["equal_history"])
            self.assertEqual(p["visible_differences"],["annual","autosaves"])
            self.assertEqual(p["first_each"]["controllers"]["index"],first)
            self.assertEqual(p["first_each"]["global"]["index"],world)
            intervals=p["equal_tick_intervals"]
            expected=[(0,first)]
            if first==544:
                expected.append((1444,1734))
                last=intervals[-1]
                self.assertEqual((last["first"],last["last"]),([792144,4,4625380],[792173,3,5142376]))
                self.assertEqual(list(last["before"]["changes"]),["16777225"])
                self.assertEqual(list(last["after"]["changes"]),["16777224"])
            self.assertEqual([(x["start"],x["stop"]) for x in intervals],expected)

    def test_complete_product(self):
        data=json.loads((ROOT/"evidence/proof-v24t.json").read_bytes())
        batch=recorded()["proof"]
        self.assertEqual((data["original"],data["candidate"]),(ORIGINAL,V24T))
        self.assertEqual(batch["variants"]["T"]["image"],V24T)
        self.assertEqual(data["inventory"]["fixed_changed_bytes"],10)
        self.assertEqual(set(data["inventory"]["fixed_intervals"]),{"word_update"})
        self.assertEqual(data["inventory"]["size"],75410520)
        self.assertEqual(batch["steps"]["T"],data["steps"]|dict(mutants=data["words"]["negative"]))
        self.assertEqual(batch["parent"],data["words"]["parent"])
        self.assertEqual(batch["variants"]["T"]["iteration"],data["words"]["iteration"])
        self.assertEqual(data["steps"]["parent"],124)

    def test_layout(self):
        saved=recorded()["proof"]
        self.assertEqual(saved["negative"],"R changes boundaries")
        self.assertEqual(sum(saved["parent"]["counts"].values()),1208)
        self.assertEqual(saved["proof"],word_update.proof())
        self.assertEqual(set(saved["steps"]),{"N","T"})
        for key,r in saved["steps"].items():
            sizes=saved["variants"][key]
            self.assertEqual((sizes["loop"],sizes["exit_padding"]),(13,0))
            self.assertEqual(sizes["iteration"],dict(again=128,done=128))
            self.assertEqual(r["loop"],saved["steps"]["N"]["loop"])
            self.assertEqual(len(r["loop"]),13)
            self.assertEqual([s["ignored"] for s in r["steps"]],[[],["rax"],["rax","rbx"],["rax"],[]])
            self.assertEqual([s["pc"] for s in r["steps"]],r["loop"][2:7])
            self.assertEqual({k for k,v in r["checks"].items() if v["status"]=="sat"},
                             {f"after_{n}_temporaries" for n in (2,3,4)})
            for i in range(1,6):
                self.assertEqual(r["checks"][f"after_{i}"]["status"],"unsat")
            if key=="T":
                self.assertEqual(r["checks"]["after_4_flags"]["status"],"unsat")
            self.assertTrue(all(row["changed"] for row in r["mutants"].values()))
            self.assertEqual(set(r["exit"]["checks"]),{"rotate","successor"})

    def test_measurements(self):
        result=recorded()
        data=bench.scores(result)
        for k,n in (("N",24),("T",23),("R",24)):
            self.assertEqual(Counter(r[k]["direction"] for r in data.values()),
                             dict(faster=n,mixed=30-n))
            self.assertTrue(all(d<0 for d in data["mixed"][k]["changes"]))
        for col in zip(*bench.ORDERS,strict=True):
            self.assertEqual(Counter(col),dict.fromkeys(bench.KEYS,2))
        for attr in ("proof","records"):
            m=copy.deepcopy(result)
            if attr=="proof":
                m[attr]["steps"]["N"]["loop"].pop()
            else:
                m[attr][1]=m[attr][0]
            with self.assertRaises(ValueError):
                bench.scores(m)
