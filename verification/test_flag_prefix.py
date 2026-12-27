"""Recheck prefix experiments without their native programs."""
from copy import deepcopy
from pathlib import Path
import json
from unittest import TestCase

from benchmarks import flag_prefix as fixture


class Prefix(TestCase):
    def test_order_and_threshold(self):
        self.assertEqual(len(set(fixture.ORDERS)),14)
        for i in range(7):
            col=[row[i] for row in fixture.ORDERS]
            self.assertEqual({k:col.count(k) for k in fixture.ALL},dict.fromkeys(fixture.ALL,2))
        for a,b in zip(fixture.ORDERS[::2],fixture.ORDERS[1::2],strict=True):
            self.assertEqual(a,b[::-1])
        base=[200]*14
        self.assertEqual(fixture.compare([198]*14,base)["direction"],"faster")
        self.assertEqual(fixture.compare([205]*14,base)["direction"],"slower")
        self.assertEqual(fixture.compare([199]*13+[201],base)["direction"],"mixed")
        self.assertEqual(fixture.compare([170]+[195]*13,base)["direction"],"mixed")

    def test_complete_measurements(self):
        record=json.loads((Path(__file__).resolve().parents[1]/"benchmarks/flag-prefix.json").read_bytes())
        rows=fixture.summary(record)
        self.assertEqual(set(rows),{"all","earlier","short","other","inside","edge"})
        raw=fixture.summarize(record)
        winners=[k for k,v in raw.items() if v["I"]["O"]["direction"]=="faster"]
        self.assertEqual(len(winners),15)
        self.assertTrue(all(k.endswith("/mixed") for k in winners))
        self.assertEqual({k for k,v in raw.items() if v["I"]["O"]["slow"]>=13},
                         {"14/38/first","4094/38/first"})
        self.assertEqual(rows["all"]["I/O"]["slower"],0)
        self.assertEqual([rows["earlier"][k+"/O"]["slower"] for k in fixture.PFX],[30,26,32,24])
        for role in ("I",*fixture.PFX):
            status=record["programs"][role]["verify"]
            self.assertEqual(status["scope"],"fixture")
            self.assertEqual(len(status["queries"]),1 if role=="I" else 13)
            self.assertEqual((status["returned"],status["fault"]),(472,246))
            for ref in fixture.CONTROLS:
                key=role+"/"+ref
                for name,m in (("all",300),("earlier",53),("short",120),("other",180),("inside",208),("edge",92)):
                    group=rows[name][key]
                    self.assertEqual(sum(group[t] for t in ("faster","slower","mixed")),m)
                for metric in ("faster","mixed","slower","warnings"):
                    self.assertEqual(rows["all"][key][metric],sum(rows[x][key][metric] for x in ("short","other")))
        bad=deepcopy(record)
        bad["runs"][-1]["times"][0]=0
        with self.assertRaisesRegex(ValueError,"invalid group"):
            fixture.summarize(bad)
        bad=deepcopy(record)
        bad["programs"]["P8"]["verify"]["control"]["changed"]=[]
        with self.assertRaisesRegex(ValueError,"flag counterexample"):
            fixture.profile(bad)
