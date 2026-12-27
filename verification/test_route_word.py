import json
from pathlib import Path
from unittest import TestCase

from . import route_word as w
from .stock_closure import ORIGINAL, PRODUCT


class WordProof(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((Path(__file__).resolve().parents[1]/'evidence/route-word.json').read_bytes())

    def test_images(self):
        data = self.record
        self.assertEqual(data['images'],dict(stock=ORIGINAL,product=PRODUCT))
        self.assertEqual(data['source'],w.sha(Path(w.__file__).read_bytes()))
        self.assertEqual(data['conditions'],w.conditions())
        self.assertEqual({int(k,16):int(v[0],16) for k,v in data['ranges'].items()},w.RANGES)
        self.assertEqual(data['original'],data['product'])
        self.assertEqual(len(list(w.matrix())),264)
        self.assertEqual(data['original']['count'],264)
        self.assertEqual(data['original']['mismatch'],0)

    def test_cases(self):
        rows = self.record['cases']
        self.assertEqual(len(rows),8)
        for low in (6,7):
            for mode in ('list','table'):
                v = 0x600+low
                pair = [r for r in rows if r['how']==mode and r['value']==v]
                self.assertEqual([r['word'] for r in pair],[v,v+4096])
                for r in pair:
                    self.assertEqual(r['actual'],w.expected(r['word'],v,mode))
                    self.assertEqual(r['callbacks'],w.contract(r['actual']))
                self.assertEqual([r['actual']['result'] for r in pair],[0,1])
                self.assertNotEqual(pair[0]['callbacks'],pair[1]['callbacks'])

    def test_changed_conditions(self):
        controls = self.record['controls']
        self.assertEqual(set(controls),set(w.CONTROL))
        for k,(wrong,calls,flips) in {'unsigned':(44,44,0),'treat_equal_as_less':(16,16,16),
                                      'low_only':(132,44,44)}.items():
            sample = controls[k]
            self.assertEqual([sample[t] for t in ['mismatch','callbacks_changed','changes']],
                             [wrong,calls,flips])
            s = sample['first']
            self.assertEqual(w.expected(s['word'],s['value'],s['how']),s['want'])
            self.assertNotEqual(s['actual'],s['want'])
            self.assertEqual(s['wanted'],w.contract(s['want']))
        self.assertNotEqual(controls['unsigned']['first']['calls'],controls['unsigned']['first']['wanted'])
