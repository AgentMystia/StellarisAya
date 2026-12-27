"""Lock the opening discrepancy, including the previously unobserved prefix."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,V25RA


ROOT=Path(__file__).resolve().parents[1]/"evidence"


def read(name):
    return json.loads((ROOT/(name+".json")).read_bytes())


class Country(TestCase):
    def test_annual(self):
        data=read("flag-country")
        previous=read("flag-targets")
        self.assertEqual(data["settings"],previous["settings"])
        self.assertEqual(data["table"],previous["table"])
        self.assertEqual(data["dlc"],previous["dlc"])
        self.assertTrue(data["compare"]["same_history"])
        self.assertEqual(data["compare"]["ticks"],dict(ticks=3598,first=None,ai_changes=0,global_changes=0))
        for i,(r,prev) in enumerate(zip(data["runs"],previous["runs"],strict=True)):
            self.assertEqual(r["tag"],("eq24cO","eq24cRA")[i])
            self.assertTrue(r["same_earlier_history"])
            self.assertEqual((r["identity"],r["history"],r["controllers"]),(prev["identity"],prev["history"],250762))
            for j,w in enumerate(r["windows"]):
                self.assertEqual(w["branches"],dict(valid=512))
                self.assertFalse(w["unmatched"])
                self.assertEqual(sum(w["references"].values()),512)
                self.assertEqual(len(w["references"]),((8,8,9),(1,8,9))[i][j])
                self.assertEqual(w["predicted"]["indices"],{"-1":511,"140":1})
                for g in w["groups"]:
                    self.assertEqual((g["mask"],g["cached"],g["name"],g["changed"]),(4,False,"CHasCountryFlag",0))
            w=r["windows"][0]
            extra=(67,1608)[i]
            self.assertEqual(w["bounds"],dict(change=extra,limit=512+extra,early=False))
            self.assertEqual(w["extension"]["branches"],dict(valid=extra))
            self.assertFalse(w["extension"]["unmatched"])
            self.assertEqual(w["previous"]["fields"],({},dict(offset=67))[1-i])

    def test_prefix(self):
        data=read("flag-country")
        same=data["compare"]
        first=same["calls"][0]
        self.assertEqual((first["same"],first["fields"]["key"],first["fields"]["caller"]),(0,512,512))
        tail=same["opening_tail"]
        self.assertTrue(tail["bijective"])
        self.assertEqual(tail["length"],579)
        self.assertEqual(tail["skip"],[0,1541])
        self.assertEqual(tail["raw"]["fields"],dict(index=579,reference=579,offset=67))
        self.assertEqual(tail["after_renaming"]["fields"],dict(offset=67))
        self.assertEqual([row[1] for row in tail["references"]],[1,2,3,4,5,6,7,0])
        for extra in same["calls"][1:]:
            self.assertEqual(extra["fields"],dict(offset=88))
        left,right=[r["windows"][0]["segments"] for r in data["runs"]]
        self.assertEqual([b["size"] for b in left["blocks"]],[67,512])
        self.assertEqual([b["size"] for b in right["blocks"]],[1541,67,512])
        self.assertEqual([b["count"] for b in right["blocks"]],[21801764,21801764,21809371])
        for a,b in zip(left["blocks"],right["blocks"][1:],strict=True):
            self.assertEqual(a|dict(start=a["start"]+1541),b)
        prefix=right["blocks"][0]
        self.assertEqual(prefix["indices"],{"-1":1540,"140":1})
        self.assertEqual(prefix["keys"],[1,770,770])
        self.assertEqual(prefix["keys_per_source"],[1,1,1])
        self.assertEqual(prefix["reads"],457521)
        self.assertEqual(prefix["callers"],{"0x2d753e7":1,"0x2d75ff7":770,"0x2d7602a":770})
        repeated,=right["repeated"]
        self.assertEqual(repeated["observations"]["fields"],dict(index=512,count=512))
        self.assertEqual(repeated["observations"]["remaining"],[1029,0])

    def test_cross(self):
        data=read("flag-country-replay")
        source=read("flag-country")
        self.assertEqual(data["programs"],[ORIGINAL,V25RA])
        self.assertEqual(data["observations"],{r["tag"]:r["file"] for r in source["runs"]})
        per=data["per_program"]
        self.assertEqual(set(per["controls"]),{"valid","bounds","cache","empty","stale","absent"})
        for c in per["controls"].values():
            self.assertEqual((c["calls"],c["reads"]),(18,1712))
        for i,(tag,want) in enumerate((("eq24cO",[1360,403452,3,438812]),("eq24cRA",[2901,860973,4,936399]))):
            record=per["histories"][tag]
            for key,expected in (("literal",want),("after_expression",[243,50102,0,55205])):
                blocks=[w[key] for w in record["windows"]+[record["extension"]]]
                self.assertEqual([sum(w[k] for w in blocks) for k in ("calls","reads","hits","events")],expected)
            for w,source_row in zip(record["windows"],source["runs"][i]["windows"],strict=True):
                self.assertEqual(sum(c["reads"] for c in w.values()),source_row["predicted"]["reads"])
