"""Recompute the dispatch proof on the small fixture, without game or save data."""
from collections import Counter
import json
from unittest import TestCase

from patcher import build,ORIGINAL
from . import resource_gate as subject
from benchmarks import resource_gate as time


class View:
    def __init__(self,bytes_):
        self.data=bytes_

    def __getitem__(self,k):
        if not isinstance(k,slice) or k.start<subject.PAD or k.stop>subject.END:
            raise ValueError(k)
        return self.data[k.start-subject.PAD:k.stop-subject.PAD]


class ResourceGate(TestCase):
    def test_dispatch(self):
        stats=json.loads(time.CERT.read_bytes())
        self.assertEqual(stats["stock"],ORIGINAL)
        self.assertEqual(list(stats["parents"]),["O","W16","W8"])
        self.assertEqual(stats["parents"]["O"]["proof"],subject.symbolic(View(subject.STOCK),"O"))
        variants=stats["fixtures"]
        self.assertEqual(set(variants),set(subject.NEW))
        # W8 and W16 live at the very same helper address. Each gate
        # therefore has identical branch bytes under the two parents.
        self.assertEqual(len({v["fragment"] for v in variants.values()}),6)
        self.assertEqual(len({(v["parent"],v["fragment"]) for v in variants.values()}),9)
        for k in subject.NEW:
            body=subject.block(k)
            self.assertEqual(build.digest(body),variants[k]["fragment"])
            model=subject.symbolic(View(body),k)
            self.assertEqual(model,variants[k]["symbolic"])
            self.assertTrue(all(v["status"]=="unsat" for v in model["answers"].values()))
            negative=variants[k]["mutation"]
            i=int(negative["pc"],16)-subject.PAD
            corrupt=body[:i]+bytes.fromhex("4839cf")+body[i+3:]
            wrong=subject.symbolic(View(corrupt),k,negative=True)
            self.assertEqual(wrong["answers"]["successors"],negative["answer"])
            self.assertEqual(negative["diff"],["eflags"])

    def test_native(self):
        stats=json.loads(time.CERT.read_bytes())
        rows=stats["fixtures"]
        self.assertEqual(len({r["native"]["all"] for r in rows.values()}),1)
        for k,r in rows.items():
            self.assertEqual(r["cases"],dict(normal=627,publication=1047,late=204,failed=204))
            self.assertEqual(r["native"]["resource"],1728)
            self.assertEqual(r["parent"],subject.source(k))
            if k in subject.SAME:
                self.assertEqual(r["intermediate"]["instructions"],2512)
                self.assertEqual(r["intermediate"],rows["A"]["intermediate"])
            else:
                self.assertIsNone(r["intermediate"])

    def test_predeclared_groups(self):
        self.assertEqual(len(time.KEYS),13)
        self.assertEqual(len(time.ORDERS),26)
        self.assertEqual(len(time.CASES),208)
        self.assertEqual(time.ORDERS[::2],tuple(q[::-1] for q in time.ORDERS[1::2]))
        for row in zip(*time.ORDERS,strict=True):
            self.assertEqual(Counter(row),dict.fromkeys(time.KEYS,2))
        baseline=[100]*26
        for values,status in (([101]*26,"slower"),([99]*26,"faster"),([100]*26,"mixed"),
                              ([99]*25+[110],"mixed"),([110]*25+[180],"mixed")):
            self.assertEqual(time.direction(values,baseline,100)["direction"],status)

    def test_parent_observations(self):
        data=json.loads((time.PLAN.parent/"resource-gate.json").read_bytes())
        self.assertEqual(len(data["runs"]),338)
        table=time.summarize(data)
        for key in subject.SAME:
            changes=[v[key]["O"] for v in table.values()]
            self.assertEqual({v["direction"] for v in changes},{"mixed"})
            self.assertTrue(all(v["slow"]<24 for v in changes))
        group=[(39,8,51,11),(51,59,88,14),(43,59,93,13),
               (44,31,58,12),(45,72,88,14),(42,68,93,13)]
        for key,(good,bad,warnings,common) in zip(subject.GROUPED,group,strict=True):
            def count(d,points=time.LENGTHS):
                return sum(q[key]["O"]["direction"]==d for label,q in table.items()
                           if int(label.split("/")[-1]) in points)
            self.assertEqual((count("faster"),count("slower")),(good,bad))
            self.assertEqual(count("slower",range(34)),bad)
            self.assertEqual(count("faster",time.HOT),common)
            self.assertEqual(sum(q[key]["O"]["slow"]>=24 for q in table.values()),warnings)
        self.assertEqual(table["resource/miss/3"]["P8"]["O"]["direction"],"slower")
        for changed in (data["runs"][:-1],data["runs"][::-1]):
            with self.assertRaises(ValueError):
                time.summarize(data|dict(runs=changed))
