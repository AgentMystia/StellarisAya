from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from . import profile_sites as f
from .profile_opportunity import views

class SiteTests(TestCase):
    def setUp(self):
        self.frames = [(16,24,"a","parent"),(32,44,"a","x")]
        self.sites = {"x":dict(family="a",parent="0x10",start="0x11",end="0x14",helper="0x20")}
        self.detail = {"0x10":dict(family="a",kind="parent",stop="0x18",samples=7,call_samples=2),
                       "0x20":dict(family="a",kind="x",samples=3)}
        self.pcs = Counter({16:1,17:2,19:3,20:1})

    def test_overlapping_or_inconsistent(self):
        for a,b in ((15,16),(16,18),(17,19),(19,20),(20,25)):
            more = {**self.sites,"y":dict(self.sites["x"],start=hex(a),end=hex(b),helper=None)}
            with self.assertRaises(ValueError):
                f.table(self.frames,more)
        with self.assertRaises(ValueError):
            f.table(self.frames[:1],self.sites)
        with self.assertRaises(ValueError):
            f.table(self.frames+[(42,46,"b","parent")],self.sites)

    def test_inclusive_parent(self):
        code = f.table(self.frames,self.sites)
        code[16].update(points=set(range(16,24)),calls={17})
        d = self.detail
        rows = f.counts(self.pcs,code,self.sites,d,"R")
        self.assertEqual(rows["0x10"],dict(parent=7,call=2,rest=2,helpers=3,total=10,
                         sites={"x":dict(at=5,helper=3)}))
        self.assertEqual(f.audit(rows,self.sites,d,"R"),10)
        for key in ("parent","call","helpers","rest","total"):
            wrong = deepcopy(rows)
            wrong["0x10"][key]+=1
            with self.assertRaises(ValueError):
                f.audit(wrong,self.sites,d,"R")
        with self.assertRaises(ValueError):
            f.counts(self.pcs,code,self.sites,d,"A")
        source = {"0x10":d["0x10"]}
        unmodified = f.counts(self.pcs,code,self.sites,source,"A")
        self.assertEqual(f.audit(unmodified,self.sites,source,"A"),7)
        self.pcs[20]+=1
        with self.assertRaises(ValueError):
            f.counts(self.pcs,code,self.sites,d,"R")

    def test_observed(self):
        here=Path(__file__).resolve().parents[1]
        base=here/"evidence"
        data=json.loads((base/"profile-sites.json").read_bytes())
        for name,digest in data["files"].items():
            if name in ("profile_sites.py","cloud-profile.json"):
                case=(here/"benchmarks" if name.endswith(".py") else base)/name
                self.assertEqual(sha256(case.read_bytes()).hexdigest(),digest)
        ref=json.loads((base/"cloud-profile.json").read_bytes())
        self.assertEqual(data["windows"].keys(),ref["pairs"].keys())
        self.assertEqual([len(data["branches"]["edges"][hex(i)]) for i in (f.COPY,f.LINK,*f.INSERT)],
                         [3,3,20,2,3])
        self.assertFalse(any(data["branches"]["additional"].values()))
        for date,pair in ref["pairs"].items():
            self.assertEqual(len(pair["sites"]),35)
            for role,arm in zip(("A","R"),pair["arms"],strict=True):
                counts=data["windows"][date][role]
                view=views(arm["profile"])
                self.assertEqual(view.keys(),counts.keys())
                for k,obs in view.items():
                    partition=obs["regions"]
                    rows=counts[k]
                    self.assertEqual(len(rows),28)
                    self.assertEqual(f.audit(rows,pair["sites"],partition["detail"],role),
                                     sum(group["samples"] for group in partition["groups"].values()))
                    bad=deepcopy(rows)
                    bad[hex(f.COPY)]["parts"]["check"]+=1
                    with self.assertRaises(ValueError):
                        f.audit(bad,pair["sites"],partition["detail"],role)
