from copy import deepcopy
from unittest import TestCase

from . import cloud_history as report, cloud_routes as routes, calendar_trade, observed_calls


class TestCloudHistory(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = report.load("cloud-v29cb")
        cls.samples = cls.record["pairs"]

    def test_distinct_arms_and_valid_clocks(self):
        self.assertEqual(report.conditions(self.record), 14)
        self.assertEqual(report.audit(self.samples), self.record["audit"])
        self.assertEqual(self.record["audit"]["primary"]["A"]["ticks"], 21576)
        self.assertEqual(self.record["audit"]["primary"]["J"]["ticks"], 21576)
        self.assertEqual([v["arms"][0]["sync"]["monthly_waits"] for v in self.samples],
                         [12,12,12,12,12,12,11])
        for ix in (0,-1):
            pair=deepcopy(self.samples[ix])
            for arm in pair["arms"]:
                arm["sync"]["monthly_waits"]=23-arm["sync"]["monthly_waits"]
            with self.assertRaisesRegex(ValueError,"year or input coverage"):
                report.pair_check(pair)
        self.assertEqual(calendar_trade.audit(report.load("calendar-trade"),self.samples[4]),53)
        for arm in self.samples[4]["arms"]:
            returned, paused, saved = self.record["closing"][arm["id"]]
            self.assertEqual((returned["count"], paused["count"]), (670340875,670340877))
            self.assertEqual(returned["controllers"], paused["controllers"])
            self.assertEqual(saved, paused)
            self.assertFalse(arm["join"]["stable_after_return"])
            self.assertEqual(arm["join"]["saves"]["ayaend"]["error"], "global checkpoint mismatch")

    def test_prevent_replacement_or_loss(self):
        for case in (self.samples[1:], self.samples[:1]+self.samples, self.samples[::-1]):
            with self.assertRaises(ValueError):
                report.audit(case)
        p = deepcopy(self.samples)
        p[2]["arms"][0]["id"] = p[1]["arms"][0]["id"]
        with self.assertRaisesRegex(ValueError, "reused"):
            report.audit(p)
        for mutation in ["api","exit","raw","dlc","phase","pre","provider","branch"]:
            p = deepcopy(self.record)
            a = p["pairs"][0]["arms"][0]
            if mutation=="api":
                p["environment"]["probe"]["objects"] -= 1
            if mutation=="exit":
                a["sdk"] = [[1,1]]
            if mutation=="raw":
                a["raw"]["root"] = "0"*64
            if mutation=="dlc":
                p["environment"]["host"]["enabled"].pop()
            if mutation=="phase":
                p["closing"][a["id"]][0]["digest"] = "0"*64
            if mutation=="pre":
                p["errors"][p["pairs"][0]["label"]]["setup"]["changed"] = 0
            if mutation=="provider":
                a["api_providers"]["dlsym"] = ["unresolved or main"]
            if mutation=="branch":
                p["pairs"][1]["delta"]["total"] = 0
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                report.conditions(p)
                report.audit(p["pairs"])

    def test_ordered_clock_and_sensitivity(self):
        record = report.load("calendar-trade")
        pair = self.samples[4]
        self.assertEqual(record["summary"]["changed"]["natural"]["passed"]["count"],2)
        self.assertEqual(record["summary"]["changed"]["plus_one"]["passed"],dict(count=1,first=16))
        for changed in ("request","result","instant","pair"):
            test = deepcopy(record)
            if changed=="request":
                test["cases"][0:2] = test["cases"][0:2][::-1]
            if changed=="result":
                test["cases"][0]["actual"]["remainder"] += 1
            if changed=="instant":
                test["cases"][0]["natural_second"] += 1
            if changed=="pair":
                test["trials"].reverse()
            with self.subTest(change=changed), self.assertRaises(ValueError):
                calendar_trade.audit(test,pair)

    def test_route_archive(self):
        history = routes.analyze(self.samples,self.record["snapshots"])
        self.assertEqual(history,self.record["route_tests"])
        self.assertEqual(set(history),set(routes.WATCH))
        for p in self.samples[-2:]:
            for arm in p["arms"]:
                with self.subTest(trial=arm["id"]):
                    q = deepcopy(arm)
                    q["path"]["pairs"].pop()
                    with self.assertRaises(ValueError):
                        routes.route_trial(q,self.record["snapshots"][q["id"]])

    def test_isolated_calls(self):
        data = report.load("cloud-calls")
        self.assertEqual(observed_calls.check(data,self.samples),data["total"])
        first = next(iter(data["runs"].values()))
        first["windows"][0]["replayed"] -= 1
        with self.assertRaises(ValueError):
            observed_calls.check(data,self.samples)
