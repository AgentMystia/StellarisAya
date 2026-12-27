import unittest
from copy import deepcopy
from types import SimpleNamespace

from .calendar_trade import replay, observed
from .trade_decision import calculate


class TestCalendarTrade(unittest.TestCase):
    def setUp(self):
        self.model = SimpleNamespace(observe=calculate)
        self.events = [
            dict(point="time",day=831686,tick=4,source=64,target=16777218,seconds=1798390926),
            dict(point="gate",day=831686,tick=4,modulus=2500,threshold=100,remainder=1492,passed=False),
            dict(point="time",day=831686,tick=4,source=64,target=167772230,seconds=1798390926),
            dict(point="gate",day=831686,tick=4,modulus=2500,threshold=20,remainder=1879,passed=False)]

    def test_same_second_is_two_requests(self):
        times=[1798390926,1798390927]
        result=replay(self.model,self.events,deepcopy(self.events),times)
        self.assertEqual(result["summary"]["requests"],2)
        self.assertEqual(result["summary"]["different_natural_seconds"],1)
        self.assertNotEqual(result["cases"][0]["actual"],result["cases"][1]["actual"])

    def test_changed_or_missing_request_rejected(self):
        for other in [self.events[2:]+self.events[:2],self.events[:-1],[],self.events[:2]]:
            with self.assertRaises(ValueError):
                replay(self.model,self.events,other,[1,2])
        bad=deepcopy(self.events)
        bad[1]["day"]+=1
        with self.assertRaises(ValueError):
            observed(bad)

    def test_equal_recorded_errors_do_not_pass(self):
        for field,value in [("remainder",1),("passed",True),("passed",0)]:
            bad=deepcopy(self.events)
            bad[1][field]=value
            with self.assertRaises(ValueError):
                replay(self.model,bad,deepcopy(bad),[1,2])
