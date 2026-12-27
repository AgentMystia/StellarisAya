"""Check the independent query model and pairing rule without launching binaries."""
from unittest import TestCase
from collections import Counter
from copy import deepcopy
import json

from benchmarks import flag_page as fixture


class TestFlagFixture(TestCase):
    def test_unsigned_result_includes_live_high_bytes(self):
        for n in fixture.LENGTHS:
            self.assertEqual(fixture.expected(n,0),fixture.N if n else 0)
            self.assertEqual(fixture.expected(n,1),fixture.N*(((n-1)&~255)|1) if n else 0)
            self.assertEqual(fixture.expected(n,2),0)
        self.assertEqual(fixture.expected(1025,1),1025*fixture.N)
        self.assertEqual(len(fixture.LABELS),300)
        self.assertEqual(len(set(fixture.LABELS)),300)

    def test_each_position_twice_and_both_directions(self):
        for i in range(len(fixture.KEYS)):
            column=[o[i] for o in fixture.ORDERS]
            for k in fixture.KEYS:
                self.assertEqual(column.count(k),2)
        self.assertEqual(len(set(fixture.ORDERS)),12)
        for a,b in zip(fixture.ORDERS[::2],fixture.ORDERS[1::2],strict=True):
            self.assertEqual(a,b[::-1])

    def test_ambiguous(self):
        reference=[100]*12
        for comparison in ([100]*12,[90]*11+[101],[50]+[99]*11):
            self.assertEqual(fixture.compare(comparison,reference)["direction"],"mixed")
        self.assertEqual(fixture.compare([80]*12,reference)["direction"],"faster")
        self.assertEqual(fixture.compare([110]*12,reference)["direction"],"slower")

    def test_process_results(self):
        raw=json.loads((fixture.HERE/"flag-page.json").read_bytes())
        report=fixture.summarize(raw)
        self.assertEqual((len(raw["runs"]),len(report)),(72,300))
        for k,f,s,r in (("Z4",79,54,39),("Z8",87,53,33),("Z16",73,98,56)):
            status=Counter(record[k]["O"]["direction"] for record in report.values())
            self.assertEqual(status,dict(faster=f,slower=s,mixed=300-f-s))
            self.assertEqual(sum(record[k]["R"]["direction"]=="slower" for record in report.values()),r)
        slow=[int(tag.split("/")[1]) for tag,r in report.items() if r["Z8"]["O"]["direction"]=="slower"]
        self.assertEqual((min(slow),max(slow)),(2,17))
        self.assertEqual(report["0/7/miss"]["Z8"]["O"]["direction"],"slower")
        self.assertEqual(report["0/60/mixed"]["Z8"]["O"]["direction"],"faster")
        bad=deepcopy(raw)
        bad["runs"][0]["group"]=1
        with self.assertRaisesRegex(ValueError,"process order"):
            fixture.summarize(bad)
