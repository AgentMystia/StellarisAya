"""The joint daily calculation never overwrites the annual release decision."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import decade_boundaries as report,guarded_release


class AnnualWindows(TestCase):
    def verify_decade(self,version):
        base=json.loads((report.ROOT/(version+"-decade.json")).read_bytes())
        sources=json.loads((report.ROOT/(version+"-daily.json")).read_bytes())
        public=json.loads((report.ROOT/(version+"-release.json")).read_bytes())
        cohort=report.COHORTS[version]
        self.assertEqual(guarded_release.read_saved(cohort=cohort),public)
        details=report.audit(base,sources)
        self.assertEqual(details["totals"],public["decade"]["totals"])
        self.assertEqual(len(details["years"]),10)
        self.assertLessEqual(details["sampled"],3590)
        self.assertEqual(sum(details["witness_costs"]),details["extra"])
        broken=deepcopy(sources)
        broken["years"][2]["solution"]["witness"].pop()
        with self.assertRaisesRegex(ValueError,"gaps"):
            report.audit(base,broken)
        broken=deepcopy(sources)
        broken["years"][4]["solution"]["extra"]+=5
        with self.assertRaisesRegex(ValueError,"descent"):
            report.audit(base,broken)
        broken=deepcopy(sources)
        broken["years"][0]["saves"]["gamestate"]["sizes"][0]+=1
        with self.assertRaisesRegex(ValueError,"archive mismatch"):
            report.audit(base,broken)
        return details

    def test_guarded(self):
        details=self.verify_decade("v25g")
        r=details["years"]
        self.assertEqual(r[0]["count"],[670583281,670621789])
        self.assertEqual(r[1]["controllers"],[67,66])
        self.assertEqual(r[7]["controllers"],[66,66])
        self.assertEqual(r[7]["count"],[876868967,873713791])
        self.assertEqual((r[7]["shared"],r[7]["changed"]),(65,31))
        self.assertEqual(details["annual_same"],dict(controllers=[1,5,8,9,10],date=list(range(1,11))))
        self.assertEqual(details["observed"],[0,0])
        self.assertEqual((details["sampled"],details["separate"],details["extra"]),(3590,3333,6495886880))
        self.assertEqual((r[0]["first"]["day"],r[0]["first"]["gap"]),(831901,205037))
        self.assertEqual((r[-1]["peak"]["day"],r[-1]["peak"]["gap"]),(835280,4384727))
        self.assertTrue(all(y["first_labels"]==["species_db"]*2 for y in r))

    def test_motion(self):
        details=self.verify_decade("v28m")
        r=details["years"]
        self.assertEqual(details["totals"],[667.764,675.309])
        self.assertEqual(r[3]["seconds"],[62.802,81.973])
        self.assertEqual(details["annual_same"],dict(controllers=[1,3,5,7],date=list(range(1,11))))
        self.assertEqual(details["observed"],[0,0])
        self.assertEqual((details["sampled"],details["separate"],details["extra"]),(3590,3085,1019378025))
        self.assertEqual(details["witness_costs"],[319273530,700104495])
        self.assertEqual((r[0]["first"]["day"],r[0]["first"]["gap"]),(831918,9262))
        self.assertEqual((r[2]["peak"]["day"],r[2]["peak"]["gap"]),(832643,796212))
        self.assertEqual([y["separate"] for y in r],[5,311,359,359,359,287,359,359,342,345])
        self.assertEqual((r[0]["count"],r[0]["controllers"]),([670327172,670333075],[68,68]))
        self.assertEqual((r[0]["shared"],r[0]["changed"]),(68,27))
        self.assertEqual((r[9]["count"],r[9]["controllers"]),([936443276,936290204],[70,68]))
        self.assertTrue(all(y["first_labels"]==["species_db"]*2 for y in r))
        raw=json.loads((report.ROOT/"v28m-daily.json").read_bytes())
        self.assertEqual([x["day"] for x in raw["inputs"]["first"]],[831935,831905])
        self.assertEqual([raw[k]["lengths"] for k in ("inputs","decisions","effects")],[[5,10],[7,10],[59,60]])
        self.assertEqual([raw[k]["prefix"] for k in ("inputs","decisions","effects")],[0,1,3])
        release=guarded_release.read_saved(cohort=report.COHORTS["v28m"])
        self.assertTrue(release["historical_checks"]["serial_ai"])
        self.assertFalse(release["historical_checks"]["default_decade"])
        self.assertEqual(len(release["performance"]["unresolved_or_slower"]),22)
