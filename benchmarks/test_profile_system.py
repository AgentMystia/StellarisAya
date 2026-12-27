from unittest import TestCase
from copy import deepcopy
from . import profile_system as system


class Positions(TestCase):
    def test_accounting(self):
        class Sample:
            def label(self,x):
                return {3:"next",5:"at",6:"unverified"}.get(x,"other")
        v=system.summarize({3:5,5:6,6:1,7:7},Sample())
        self.assertEqual(v["locations"],[["0x5",6,"at"],["0x3",5,"next"],["0x6",1,"unverified"]])
        self.assertEqual(system.audit(v),11)
        self.assertEqual(v["total"],19)
        for field in ("total","location","count"):
            bad=deepcopy(v)
            if field=="total":
                bad["total"]-=1
            elif field=="location":
                bad["locations"][0][0]="0x3"
            else:
                bad["locations"][0][1]+=1
            with self.assertRaises(ValueError):
                system.audit(bad)
