import copy
import json
from pathlib import Path
import unittest

from benchmarks.trade_predicates import report, measure

FOLDER=Path(__file__).resolve().parents[1]/"evidence"


def load(name):
    return json.loads((FOLDER/(name+".json")).read_bytes())


class WholeHistory(unittest.TestCase):
    def test_tapes(self):
        earlier=load("trade-window")
        clock=load("clock-observations")
        data=load("trade-predicates")
        self.assertEqual(data["sources"],earlier["sources"])
        self.assertEqual(data["comparison"],dict(common_requests=33,inputs=[],outcomes=[26],
                                                  remainders=list(range(33))))
        self.assertEqual(sum(len(v) for v in data["options"]),118)
        for key,row in data["runs"].items():
            with self.subTest(key=key):
                self.assertEqual(row["history"],earlier["records"][key]["history"])
                self.assertEqual(row["accepted"],int(key[1]=="N"))
                fields=data["fields"][key[1]]
                self.assertEqual([i for i,rec in enumerate(fields) if rec[7]],[26] if key[1]=="N" else [])
                self.assertEqual({r[3] for r in fields},{2500,3500,4500})
                self.assertEqual({r[4] for r in fields},{20,100})
                self.assertEqual(row["ticks"],earlier["records"][key]["ticks"])
                self.assertEqual(fields[26][6],12 if key[1]=="N" else 799)
        self.assertEqual(report(clock,data),data["projection"])

    def test_equalities_and_differences(self):
        data=load("trade-predicates")
        results=report(load("clock-observations"),data)
        for k,earliest,measured in (("A",[3,24,26,45,46],[46]),("B",[3,13,24],[13,24]),
                                    ("E",[13,26],[13,26]),("S",[2,6],[2,6])):
            for scope,n,pos in (("conditional",91689468,earliest),("measured",1554,measured)):
                row=results[k][scope]
                self.assertEqual(row["second"]["possible_first"],pos)
                self.assertEqual(row["remainder"]["possible_first"],pos)
                self.assertEqual(measure(row["second"]["possible_equal"]),n if k=="A" else 0)
                decision=row["decision"]
                self.assertEqual(measure(decision["possible_equal"]),n if k in "AB" else 0)
                if k in "ES":
                    self.assertEqual(decision["possible_first"],[26])
                    self.assertEqual(decision["guaranteed_first"],[26])
                    self.assertEqual(decision["latest_required"],26)
                    self.assertEqual(row["marker"],[[1,2681,0]] if k=="E" else [[-3,582,0]])
                elif k=="A" and scope=="conditional":
                    self.assertEqual(decision["possible_first"],[26])
                    self.assertEqual(measure(decision["guaranteed_equal"]),57187787)
                else:
                    self.assertEqual(measure(decision["guaranteed_equal"]),n)
                    self.assertEqual(decision["possible_first"],[])

    def test_damage(self):
        clock=load("clock-observations")
        source=load("trade-predicates")
        for k in ("response","record","schedule","predicate","identity"):
            data=copy.deepcopy(source)
            if k=="response":
                data["options"][0][0][-1]^=1
            if k=="record":
                data["fields"]["O"][0][5]+=1
            if k=="schedule":
                data["projection"]["B"]["measured"]["decision"]["guaranteed_equal"]=[]
            if k=="predicate":
                data["options"][26].pop()
            if k=="identity":
                data["runs"]["EN"]["product"]=data["runs"]["AN"]["product"]
            with self.assertRaises(ValueError):
                report(clock,data)
