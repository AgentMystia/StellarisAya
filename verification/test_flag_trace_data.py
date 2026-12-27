"""Exercise ordered replay with duplicate keys, moving tables, arbitrary alignment and a short window."""
from collections import Counter
from unittest import TestCase
from unittest.mock import patch

from benchmarks import flag_trace_data as source,flag_trace as driver


class Queries(TestCase):
    def test_filter_and_prefix(self):
        saved=dict(items=[3,3],size=2,offset=4095,key=3,observed=0,global_table=True,literal=True)
        moved=saved|dict(items=[2,3],observed=1,offset=0)
        removed=moved|dict(items=[2,2],observed=-1)
        series=source.select([saved,saved|dict(global_table=False),moved,
                              saved|dict(literal=False),removed,saved])
        self.assertEqual([(r.index,r.result,r.reads) for r in series],
                         [(0,1,1),(1,1,2),(-1,0,2),(0,1,1)])
        with patch.object(source,"LENGTHS",()):
            data,records=source.header([(31,series),(1801,[])])
        self.assertEqual(data.count(b"_Alignas(4096)"),3)
        self.assertEqual(len(records),1)
        self.assertEqual(records[0],dict(calls=4,total=524288,name="live/31",answer=3,
              reads=6,spans=4,hits=3,first=2,affected=3,changes_page=2))
        for mutation in (dict(observed=1),dict(observed=-1),dict(offset=4096),
                         dict(key=-1),dict(size=1),dict(items=[3,0x10000])):
            with self.assertRaises(ValueError):
                source.select([saved|mutation])

    def test_large_index_and_absent(self):
        values=tuple(range(337))
        q=source.Row(values,14,337,335,335).validate()
        self.assertEqual((q.result,q.reads),(257,336))
        zero=source.Row((),0,0xffffffff,1,-1).validate()
        self.assertEqual(zero.result,0)
        s=source.signature("combined",[q,zero,zero])
        self.assertEqual(s["spans"],2)
        self.assertEqual(s["total"],524289)
        self.assertEqual(s["affected"],335)
        with self.assertRaises(ValueError):
            source.Row(values,0,337,336,0).validate()

    def test_parent_controls(self):
        rows=list(source.tasks([]))
        self.assertEqual(len(rows),72)
        for label,inputs in rows:
            _,offset,n,shape=label.split("/")
            self.assertEqual(len(inputs),1024)
            self.assertEqual(set(q.offset for q in inputs),{int(offset)})
            self.assertEqual(set(q.count for q in inputs),{int(n)})
            self.assertEqual(sum(q.result for q in inputs),
                             source.old.expected(int(n),source.old.SHAPES.index(shape)))

    def test_design(self):
        self.assertEqual(len(driver.ORDERS),14)
        for row in driver.ORDERS:
            self.assertEqual(set(row),set(driver.KEYS))
        for column in zip(*driver.ORDERS,strict=True):
            self.assertEqual(Counter(column),dict.fromkeys(driver.KEYS,2))
        self.assertEqual(driver.ORDERS[::2],tuple(reversed_seq[::-1] for reversed_seq in driver.ORDERS[1::2]))
        duration=[120]*14
        self.assertEqual(driver.compare([110]*14,duration,1)["direction"],"faster")
        self.assertEqual(driver.compare([110]*13+[130],duration,1)["direction"],"mixed")
        self.assertEqual(driver.compare([121]*13+[140],duration,1)["direction"],"mixed")
        self.assertEqual(driver.compare([130]*14,duration,1)["direction"],"slower")
