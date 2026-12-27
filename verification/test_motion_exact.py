"""Verify exact dynamic costs without the private executable, including necessity witnesses."""
from collections import Counter
from copy import deepcopy
from itertools import product
from random import Random
import json
from unittest import TestCase

from benchmarks import band_trig as math
from patcher import ORIGINAL,angle_product
from . import motion_exact as exact,motion_prices as prices,motion_total as prior


class Reachability(TestCase):
    def test_closed_endpoints(self):
        for half in range(1,11):
            for limit in (1,2,3,5,10,31,192):
                counts=Counter()
                for old in range(-limit,limit):
                    y=old
                    while y>half:
                        y-=2*half
                    while y<-half:
                        y+=2*half
                    counts[y]+=1
                for y in range(-half,half+1):
                    self.assertEqual(exact.normal_weight(y,half,limit),counts[y])
        for p in range(1,20):
            for start in range(-8,7):
                stop=start+17
                for r in range(p):
                    self.assertEqual(exact.signed_count(r,p,start,stop),len([x for x in range(start,stop) if x%p==r]))

    def test_all_angle_words(self):
        output=exact.classify()
        self.assertEqual(output,exact.read(exact.FILE)["samples"])
        self.assertEqual(output["ordinary"]["total"]+output["wrap"]["total"],2**64)
        self.assertEqual(output["normalized"]["total"],2**64)
        self.assertEqual(output["folded"]["total"],628401)
        self.assertEqual(len(output["ordinary"]["classes"]),3)
        self.assertEqual(len(output["wrap"]["classes"]),6)
        self.assertEqual(sum(r["weight"] for r in output["wrap"]["classes"].values()
                             if r["path"]=="wide"),152965)
        for table in output.values():
            for row in table["classes"].values():
                self.assertEqual(math.pair(row["x"],row["x"]),row["n"])
                self.assertEqual(prior.counts(row["n"]),("tangent",row["k"],row["t"]))


class Linked(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=exact.read(exact.LINK)
        cls.costs=exact.read(exact.FILE)
        cls.detail=exact.read(prices.OUT)

    def test_wave(self):
        self.assertEqual(self.costs["link"],exact.build_hash(exact.LINK))
        self.assertEqual((self.data["stock"],self.data["candidate"]),(ORIGINAL,angle_product.PRODUCT))
        self.assertEqual(sum(v["words"] for v in self.data["components"].values()),2**64)
        for name,orig,trial in (("direct",208,135),("general",130,102),("large_square",94,65)):
            row=self.data["components"][name]
            self.assertEqual([row[k][1] for k in ("stock","candidate")],[orig,trial])
            self.assertEqual(self.costs["wave"][name][1],trial-orig)
            for role in ("stock","candidate"):
                self.assertEqual(len(row[role+"_branches"]),row[role][2])
        self.assertEqual(self.costs["adjustment"],-34)
        for name,row in self.costs["visits"].items():
            old=exact.read(prior.FILE)["groups"][name]["delta_upper"]
            self.assertEqual(row["delta"],[old[0],old[1]-17*row["visits"],*old[2:]])

    def test_parent_and_roots(self):
        parents=self.data["parents"]
        for name,point in (("independent",[-54,-166,-8,-2,1]),("folded_all",[-317,-934,-45,-20,2]),
                           ("same_abc",[-299,-890,-40,-17,1]),("folded_abc",[-308,-913,-41,-18,1])):
            self.assertEqual(parents[name]["delta"],point)
            self.assertEqual(self.costs["scope"][name]["certificate"]["delta"],point)
        for item in parents.values():
            self.assertEqual(list(prior.diff(item["stock"],item["candidate"])),item["detail"])
        self.assertIn(["a",9],parents["independent"]["actual"])
        for s,part in self.data["roots"].items():
            for key,pair in part["examples"].items():
                self.assertEqual(list(prior.diff(pair["stock"],pair["candidate"])),pair["delta"])
                if s in "ABC" and int(key)<1<<63:
                    self.assertEqual(tuple(pair["delta"][:5]),prior.delta(s,int(key)))

    def test_tightness(self):
        for key,stage in self.costs["scope"].items():
            proof=stage["certificate"]
            exact.verify_cert(stage["rows"],proof)
            rows=stage["rows"]
            for ex in proof["byte_examples"]:
                fee=prices.fee(B=1,M=ex["multiply"])[:5]
                shifted=max(sum(x*y for x,y in zip(fee,v,strict=True)) for v in rows.values())
                self.assertEqual(shifted>0,ex["delta"]>0)
            changed=deepcopy(proof)
            changed["slack"][proof["test"]][1]+=1
            with self.assertRaisesRegex(ValueError,"bad slack"):
                exact.verify_cert(rows,changed)
        self.assertEqual(self.costs["scope"]["independent"]["certificate"]["byte_examples"],
                         [dict(multiply=166,delta=0),dict(multiply=167,delta=1)])

    def test_each_extended_constraint(self):
        self.assertEqual(self.detail, json.loads(json.dumps(prices.build())))
        rng=Random(27144646)
        for group,report in self.detail["domains"].items():
            full=report["rows"]
            for mode in ("complete","interruptible"):
                rows={k:v for k,v in full.items() if mode=="interruptible" or k!="Wave"}
                proof=report[mode]
                prices.verify(rows,proof)
                for _ in range(60):
                    charges=[rng.randrange(14) for _ in range(9)]
                    charges[6]=rng.randrange(600)
                    charges[4]=rng.randrange(2000)
                    self.assertEqual(all(prices.value(v,charges)<=0 for v in rows.values()),
                        all(prices.value(rows[k],charges)<=0 for k in proof["tests"]))
                bad=deepcopy(proof)
                first=next(iter(bad["tests"].values()))
                first["prices"]=[0]*9
                with self.assertRaisesRegex(ValueError,"false counterexample"):
                    prices.verify(rows,bad)
                bound=max(prices.value(row,(1,*end)) for end in product((0,1),repeat=8) for row in rows.values())
                self.assertEqual(bound,report["prefix_box" if mode=="interruptible" else "closed_box"]["maximum"])
                self.assertLess(bound,0)
        independent=self.detail["domains"]["independent"]
        self.assertEqual((independent["closed_box"]["maximum"],independent["prefix_box"]["maximum"]),(-34,-17))
