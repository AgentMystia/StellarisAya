"""Validate round and case matching without ongoing timing inputs."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from benchmarks import index_step as ib
from benchmarks.parent_calls import Experiment
from patcher import ORIGINAL


def synthetic():
    exp=ib.TRIAL
    rows=[]
    for k in range(exp.rounds):
        for key in exp.row(k):
            ns={"O":100,"N":70,"E":120}[key]
            order=exp.order(k)
            values=[ns]*len(order)
            if k==0 and key=="E":
                values[0]=80
            rows.append(dict(k=k,key=key,cases=list(order),ns=values))
    return dict(files=dict(O="a",N="b",E="c"),original=ORIGINAL,shared="a",
                sources=exp.fingerprints(),runs=rows,answers=dict.fromkeys(exp.cases,0))


class Calls(unittest.TestCase):
    def test_index_timing(self):
        data=json.loads((ib.HERE/"index-step.json").read_bytes())
        self.assertEqual(data["metadata"]["images"],ib.IDENTITY)
        self.assertEqual(len(data["runs"]),36)
        result=ib.TRIAL.summary(data)
        for key,limit in (("N",9),("E",10)):
            self.assertEqual(Counter(row[key]["direction"] for row in result.values()),{"mixed":75})
            self.assertFalse(any(row[key]["warning"] for row in result.values()))
            self.assertEqual(max(row[key]["slower"] for row in result.values()),limit)
            self.assertTrue(all(len(row[key]["pairs"])==12 for row in result.values()))

    def test_input_shapes(self):
        exp=ib.TRIAL
        self.assertEqual((exp.rounds,len(exp.cases),exp.calls),(12,75,524288))
        for i in range(0,12,2):
            self.assertEqual(exp.row(i+1),exp.row(i)[::-1])
            self.assertEqual(exp.order(i+1),exp.order(i)[::-1])
        for col in zip(*(exp.row(k) for k in range(exp.rounds)),strict=True):
            self.assertEqual(Counter(col),dict(O=4,N=4,E=4))
        with self.assertRaisesRegex(ValueError,"unbalanced"):
            Experiment(("O","C"),("a",),(),6,1,5)

    def test_statistics(self):
        exp=ib.TRIAL
        data=synthetic()
        result=exp.summary(data)
        self.assertTrue(all(row["N"]["direction"]=="faster" for row in result.values()))
        self.assertEqual(result[exp.cases[0]]["E"]["direction"],"mixed")
        self.assertTrue(result[exp.cases[0]]["E"]["warning"])
        self.assertEqual(result[exp.cases[1]]["E"]["direction"],"slower")
        for field in ("version","case","count","time","source","identity"):
            modified=deepcopy(data)
            row=modified["runs"][0]
            if field=="version":
                row["key"]="E"
            if field=="case":
                row["cases"].reverse()
            if field=="count":
                row["ns"].pop()
            if field=="time":
                row["ns"][3]=True
            if field=="source":
                modified["sources"].clear()
            if field=="identity":
                modified["files"]["E"]=modified["files"]["O"]
            with self.assertRaises(ValueError):
                exp.summary(modified)
