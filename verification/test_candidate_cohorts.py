"""Test cohort separation using clearly synthetic trials, including a contaminated version."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase

from benchmarks import guarded_release as report,guarded_years as annual
from .test_guarded_release import experiment


def motion():
    """Artificial labels and products on a known-good test matrix. Never archives results."""
    baseline,late,screens,decade=experiment()
    fixed=deepcopy(baseline)
    g,m=annual.G,annual.M
    fixed["M"]=fixed.pop("G")
    for date,data in fixed["M"].items():
        data["images"][m.identity]=data["images"].pop(g.identity)
        tag=m.prefix+"s"+date[:4]+"M"
        data["runs"][1]["tag"]=tag
        data["pairs"][0]["tags"][1]=tag
    for row in late["runs"]:
        row.update(role=row["role"].replace("G","M"),
                   tag=row["tag"].replace(g.prefix,m.prefix).replace("G","M"))
    late["coverage"]["M"]=late["coverage"].pop("G")
    for data in screens.values():
        data["products"]=m.products
        for label,row in zip(m.order,data["runs"],strict=True):
            row.update(tag=row["tag"].replace(g.prefix,m.prefix).replace("G","M"),
                       label=label,image=m.products[label[0]])
        data["summary"]=annual.summarize(data,cohort=m)
    for role,row in zip("AM",decade["runs"],strict=True):
        row.update(tag=m.prefix+"d"+role,product=m.products[role])
    return fixed,late,screens,decade


class Suites(TestCase):
    def test_agreement(self):
        old=report.audit(*experiment())
        new=report.audit(*motion(),cohort=annual.M)
        self.assertEqual(old["historical_checks"],new["historical_checks"])
        self.assertEqual(new["version"],"v28m")
        self.assertEqual(new["identity"],annual.M.identity)
        self.assertEqual(old["fixed"],new["fixed"])
        self.assertEqual(new["late"]["positive"],{"A":1,"M":1})
        self.assertFalse(new["performance"]["unresolved_or_slower"])
        for v in new["performance"]["gates"].values():
            self.assertTrue(v["v28m_matches_original"])
            self.assertNotIn("v25g_matches_original",v)

    def test_mixed_suites(self):
        fresh=motion()
        for i in range(4):
            bad=list(fresh)
            bad[i]=experiment()[i]
            with self.assertRaises((ValueError,KeyError)):
                report.audit(*bad,cohort=annual.M)
        for candidate in (replace(annual.M,prefix=annual.G.prefix),
                          replace(annual.M,identity=annual.G.identity),replace(annual.M,version="other")):
            with self.assertRaisesRegex(ValueError,"unregistered cohort"):
                annual.summarize(fresh[2]["u"],cohort=candidate)
        row=fresh[2]["y2307"]["runs"][2]
        row["image"]=annual.G.identity
        with self.assertRaisesRegex(ValueError,"wrong process"):
            report.audit(*fresh,cohort=annual.M)
