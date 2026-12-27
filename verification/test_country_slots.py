"""No cross-process matching by a bare slot or a full numerical handle."""
from copy import deepcopy
from unittest import TestCase

from benchmarks import country_slots as slots


class Birth(TestCase):
    def test_motion_prediction(self):
        report=slots.report("v28m")
        self.assertEqual(report["load"],dict(count_change=3370,controllers=18,fields=["sync_count"],sync_change=502))
        rows={r["tag"].removeprefix("eq25m2320"):r for r in report["results"]}
        self.assertEqual({k for k,v in rows.items() if v["passed"]},{"A1","R2"})
        self.assertTrue(all(v["same_final"] and not v["retyped"] and v["removed"]==[slots.OLD] and
                            v["checks"]["summer"] and v["checks"]["total"] for v in rows.values()))
        self.assertEqual({k:v["live"] for k,v in rows.items()},dict(
            A1=[69,69,69,68],R1=[69,69,69,69],M1=[69,70,71,69],M2=[69,69,70,69],
            R2=[69,69,69,68],A2=[69,70,70,69]))
        expected={"R1":(8,"pirate","2321.02.01",False),"M1":(7,"grave_guardian","2320.06.13",True),
                  "M2":(7,"pirate","2320.10.01",True),"A2":(7,"pirate","2320.05.01",True)}
        for k,(generation,kind,changed,january) in expected.items():
            current,=rows[k]["created"]
            self.assertEqual(current,dict(generation=generation,key=generation*2**24+10,slot=10,
                                          type=kind,changed=changed,january=january))
            self.assertFalse(rows[k]["checks"][str(current["key"])+"_type_date"])

    def test_original_episodes(self):
        r=slots.report("v25g")
        self.assertEqual(r["load"],dict(count_change=3370,controllers=18,fields=["sync_count"],sync_change=502))
        self.assertTrue(all(x["passed"] and x["same_final"] and x["removed"]==[402653215] and
                            not x["retyped"] for x in r["results"]))
        events={x["tag"]:x["created"][0] for x in r["results"] if x["created"]}
        self.assertEqual(set(events),{"eq11m2320G1","eq11m2320G2","n2320r2O","n2320r4O","m2320r2O"})
        for a,b in (("eq11m2320G1","n2320r4O"),("eq11m2320G2","m2320r2O")):
            self.assertEqual(events[a]["key"],events[b]["key"])
            self.assertNotEqual(events[a]["type"],events[b]["type"])
            self.assertNotEqual(events[a]["january"],events[b]["january"])
        self.assertEqual(events["n2320r2O"]["slot"],47)

    def test_inconsistency_and_failed_prediction_are_separate(self):
        data=slots.load("evidence/v25g-country-slots.json")
        for kind in ("entries","watch"):
            altered=deepcopy(data)
            end=altered["runs"][2]["archives"][-1]
            if kind=="entries":
                end[kind]["gamestate"]="0"*64
            else:
                end[kind]["10"]["generation"]+=1
            with self.assertRaises(ValueError):
                slots.report("v25g",altered)
        r=deepcopy(data["runs"][2])
        r["archives"][-1]["watch"]["10"]["changed"]="2320.12.30"
        observation=slots.expect(r)
        self.assertFalse(observation["passed"])
        self.assertFalse(observation["checks"]["117440522_type_date"])
