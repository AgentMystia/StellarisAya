import json
from unittest import TestCase
from unittest.mock import patch

from . import observed_calls as study, observed_country as country, country_regression as quick


def question(i=0, hit=True):
    return dict(kind="flag", vtable=country.VTABLE, getter=country.layout.GET,
                trigger=True, resolved=True, mask=4, cached=False, country=0x04000003,
                key_stable=True, unchanged=True, table_stable=True,
                before=100, current=100, after=100, literal=True, key_ok=True,
                items=[22,7,7], offset=4094, size=3, key=7 if hit else 8,
                observed=1 if hit else -1, eax=1 if hit else 0, capacity=4, ordinal=i, first=31, tick=31)


class Observations(TestCase):
    def test_no_substitute_for_first_hit(self):
        row = question()
        self.assertEqual(country.question(row).reads, 2)
        self.assertEqual(country.question(question(hit=False)).reads, 3)
        for fields in (dict(items=[7,22,7]), dict(observed=2), dict(eax=2), dict(key=1),
                       dict(mask=8), dict(unchanged=False), dict(current=101), dict(country=0x410000),
                       dict(key_ok=False), dict(trigger=False), dict(cached=True), dict(capacity=2),
                       dict(resolved=False), dict(table_stable=False), dict(offset=4096)):
            with self.subTest(update=fields), self.assertRaises(ValueError):
                country.question(row|fields)

    def test_distinct_getter_boundaries(self):
        other = question()|dict(vtable=country.AFTER_GETTER, mask=1 << 29, resolved=False)
        with self.assertRaises(ValueError):
            country.question(other)
        other.pop("country")
        self.assertIsNone(study.exclusion(other))
        self.assertEqual(country.question(other).index, 1)
        self.assertEqual(study.exclusion(other|dict(mask=8)), "other_dispatch")
        self.assertEqual(study.exclusion(other|dict(table_stable=False)), "unstable")
        self.assertEqual(study.exclusion(dict(kind="motion", overlap=1)), "alias")

    def test_fixed_bounds(self):
        date = "2320.03.25"
        first,second = question(),question(1)
        def encode(rows):
            return b"".join(json.dumps(row).encode()+b"\n" for row in rows)
        markers = [dict(kind="boundary",first=a,end=b,count=2 if a==31 else 0,cap=c,phase=k)
                   for a,b,k,c in study.windows(date)]
        data = [first,second,*markers]
        self.assertEqual(study.partition(encode(data),date)[31], [first,second])
        for wrong in ([second,first,*markers],data[:-1],data+[first],[first,*markers],
                      [first,second|dict(tick=91),*markers]):
            with self.assertRaises(ValueError):
                study.partition(encode(wrong),date)
        with self.assertRaises(ValueError):
            study.partition(encode(data)[:-1],date)

    def test_fixed_subset(self):
        rows = [question(k,k%2==0) for k in range(16)]
        rows[6].update(items=[22,7,7,8], size=4)
        rows[0]["literal"] = False
        cases,stats = quick.select("sample",rows)
        self.assertEqual(stats["eligible"],15)
        self.assertEqual([q.label for q in cases], [f"sample/{k}" for k in (1,2,3,4,6)])
        self.assertEqual([q.expected for q in cases], [-1,1,-1,1,1])

    def test_fails_closed(self):
        with self.assertRaises(ValueError):
            quick.regions("new")
        # A tiny local coordinate system also tests that an allowed integer op gets through.
        spans = {"loop":(0,8)}
        with patch.object(quick, "SCAN", 0), patch.object(quick, "HALT", {2}):
            self.assertEqual(quick.decode(bytes.fromhex("89c0"),spans),{0:2})
            for sequence, reason in [("8901","memory operation"), ("0f0b","unsupported"),
                                     ("51","unsupported"), ("ffe0","indirect"), ("eb08","outside")]:
                with self.subTest(sequence=sequence), self.assertRaisesRegex(ValueError,reason):
                    quick.decode(bytes.fromhex(sequence),spans)
