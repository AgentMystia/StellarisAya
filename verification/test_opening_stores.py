from collections import Counter
import json
from pathlib import Path
from unittest import TestCase

from . import opening_stores as model
from . import opening_seeds

ROOT=Path(__file__).resolve().parents[1]/"evidence"


def sample(tid,site,counter,shared,seed=55):
    x=(counter*0xb5297a4d+seed)&model.MASK
    x=((x^(x>>8))+0x68e31da4)&model.MASK
    x=((x^(x<<8))*0x1b56c4e9)&model.MASK
    x=((x^(x>>8))*0x92d68ca2)&model.MASK
    return (tid,hex(site),counter+1,shared,seed,x,x>>8)


def encode(rows):
    return "".join(" ".join(map(str,row))+"\n" for row in rows).encode("ascii")


class Published(TestCase):
    def test_written_and_visible(self):
        # Both increments read the old counter. The final one reads their shared result.
        data=encode([sample(8,24,100,102),sample(12,46,100,101),sample(12,46,101,102)])
        row=model.parse(data,100,102,55)
        self.assertEqual(row["workload"],{"1":1,"2":2})
        self.assertEqual(row["duplicates"],{"1":[0,1]})
        self.assertEqual(row["different_shared"],1)
        self.assertEqual(row["rows"][0][-1],row["rows"][1][-1])
        self.assertEqual((row["calls"],row["distinct_values"],row["contiguous"]),(3,2,True))
        self.assertTrue(all(r["possible"] for r in model.schedules(row).values()))

    def test_report_order_not_required(self):
        data=encode([sample(4,46,102,103),sample(1,22,100,101),sample(1,22,101,103)])
        row=model.parse(data,100,103,55)
        self.assertTrue(all(r["possible"] for r in model.schedules(row).values()))
        row["rows"][0][3]=17
        results=model.schedules(row)
        self.assertTrue(results["writes"]["possible"])
        self.assertFalse(results["including_shared"]["possible"])

    def test_corruptions(self):
        source=sample(7,42,50,51)
        for index in (2,4,5,6):
            row=list(source)
            row[index]^=1
            with self.assertRaises(ValueError):
                model.parse(encode([row]),50,51,55)
        with self.assertRaises(ValueError):
            model.parse(b"",50,51,55)

    def test_recorded_stores(self):
        data=json.loads((ROOT/"opening-stores.json").read_bytes())
        controls=json.loads((ROOT/"opening-count.json").read_bytes())
        self.assertEqual(data["save"],controls["save"])
        self.assertEqual(data["settings"],controls["settings"])
        self.assertEqual((data["country"],data["day"],data["ticks"]),(16777224,792023,[3,4]))
        self.assertEqual(Counter(data["linked"]["calls"].values()),{"0x3497a90":4,"0x34361b0":10})
        for i,(run,prior) in enumerate(zip(data["runs"],controls["runs"],strict=True)):
            c=run["counter"]
            self.assertEqual(run["tag"],prior["tag"].replace("eq08","eq13"))
            self.assertEqual(run["image"],prior["product"])
            self.assertEqual(run["first_234"],prior["before"])
            self.assertEqual(run["prior"]["history"],prior["history"])
            self.assertEqual(run["prior"]["observed"],prior["controller"]["events"])
            self.assertEqual(run["prior"]["difference"],prior["controller"]["change"])
            self.assertEqual(run["history"]==prior["history"],i<2)
            self.assertEqual((len(c["rows"]),c["calls"],c["step"]),(57,57,56 if i==2 else 57))
            self.assertEqual((c["workers"],c["different_shared"]),
                             ([0,0,9,10,10,9][i],[0,0,27,20,26,28][i]))
            self.assertEqual(Counter(s for _,s,*_ in c["rows"]),c["sites"])
            self.assertEqual(c["sites"],data["runs"][0]["counter"]["sites"])
            self.assertEqual({s[1] for s in c["rows"]},set(data["linked"]["calls"]))
            self.assertEqual(c["duplicates"],{"15":[15,17]} if i==2 else {})
            self.assertTrue(c["contiguous"])
            for _,_,written,_,returned in c["rows"]:
                self.assertEqual(model.formula.word(c["start"]+written-1,c["seed"])&0x7fffffff,returned)
            self.assertEqual(run["schedules"],model.schedules(c))
            self.assertTrue(all(s["possible"] for s in run["schedules"].values()))
        recorded=data["runs"][2]["counter"]["rows"]
        self.assertEqual([recorded[n] for n in (15,17)],
                         [[t,"0x189c57c",15,17,253180681] for t in (7,9)])
        self.assertEqual(data["runs"][0]["counter"],data["runs"][1]["counter"])
        for index,p in enumerate(data["pairs"]):
            self.assertTrue(p["same_call_counts"])
            self.assertEqual(p["same_rows"],index==0)
            self.assertEqual(p["same_history"],index==0)
            if index:
                self.assertEqual(p["synchronous"]["first"]["index"],[0,234,844,234,244,234,244][index])

    def test_local_seed_destinations(self):
        runs=json.loads((ROOT/"opening-stores.json").read_bytes())["runs"]
        data=json.loads((ROOT/"opening-seeds.json").read_bytes())
        self.assertEqual(sum(data["calls"].values()),282)
        self.assertEqual(len(data["initialized"]),47)
        states={}
        for value,first,second in data["initialized"]:
            self.assertEqual(first,model.formula.word(value,opening_seeds.STREAM))
            self.assertEqual(second,model.formula.word(first,0)&0x7fffffff)
            states[value]=(first,second)
        self.assertEqual(states[253180681],(1255416081,1226691314))
        self.assertEqual(data["comparisons"],opening_seeds.project(runs,states))
        pair,=[r for r in data["comparisons"] if r["tags"]==["eq13wT1","eq13wT2"]]
        self.assertEqual((pair["values"],pair["assigned"]),(0,23))
        self.assertEqual([v["values"] for v in pair["sites"].values()],[3,8,4,8])
        self.assertTrue(all(len(set(row.values()))==1 for row in pair["sites"].values()))
