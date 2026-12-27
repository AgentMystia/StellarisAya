import json
from struct import pack
from unittest import TestCase
from unittest.mock import patch

from . import stock_entries as edges, change_scope as scope, stock_layout as layout


class TestStockClosure(TestCase):
    def test_all_gaps_including_suffix_and_size(self):
        masks = {"root_d": (3,6), "wave": (13,18)}
        base = bytes(30)
        for k in range(len(base)):
            image = base[:k]+b"\x11"+base[k+1:]
            row = scope.impact(base,image,masks)
            bounded = 3<=k<6 or 13<=k<18
            self.assertEqual(row["unknown_or_layout"], not bounded)
            self.assertEqual(row["changes"][0]["first"],k)
            self.assertEqual(row["bytes"],1)
            self.assertFalse(row["can_inherit_complete_receipt"])
            if bounded:
                self.assertEqual(layout.partition(base,image,masks)["changed"],1)
            else:
                with self.assertRaises(ValueError):
                    layout.partition(base,image,masks)
        for other in [base[:-1],base+b"\0",b""]:
            self.assertTrue(scope.impact(base,other,masks)["unknown_or_layout"])
        with self.assertRaises(ValueError):
            scope.impact(base,base,dict(masks,alias=(4,7)))

    def test_ignores_no_later_changes_or_helper_padding(self):
        base = bytes(131073)
        other = bytearray(base)
        for k in [5,65535,65536,131072]:
            other[k] = 0x51
        masks = dict(flag_helper=(0,65536),root_d=(65536,65537),wave=(131072,131073))
        result = scope.impact(base,other,masks)
        self.assertEqual(result["local"],["country","roots","wave"])
        self.assertEqual(result["bytes"],4)
        self.assertEqual(result["changes"][0]["last"],65535)
        self.assertIn("entry graph",result["joint"])
        self.assertTrue(scope.impact(base,other,masks,gaps=[(4,7)])["unknown_or_layout"])
        clean = scope.impact(base,base,masks)
        self.assertTrue(clean["same_image"])
        self.assertFalse(clean["joint"])

    def test_exact_source_environment_and_detached_digest(self):
        fixture = dict(schema=1,scope=scope.SCOPE,images={"stock":"a","product":"j"},
                       environment={"checker":"1","tool":"2"},controls=[1],references=[1],
                       frames=[1],entries=[1],layout={"changed":1},
                       local={k:1 for k in scope.ORIGINAL_FAMILIES})
        raw = json.dumps(fixture).encode()
        pin = scope.sha(raw)
        def read(b=raw, ids=fixture["images"], env=fixture["environment"]):
            return scope.read_bound(b,pin,ids,env)
        self.assertEqual(read(),fixture)
        for overrides in [dict(b=raw+b" "),dict(ids=dict(stock="a",product="new")),
                          dict(env=dict(checker="0",tool="2")),dict(env=dict(checker="1"))]:
            with self.assertRaises(ValueError):
                read(**overrides)

    def test_short_edge_signed_extremes_and_embedded_calls(self):
        # A short operand at each extreme plus negative and overlapping rel32.
        buf = bytearray(600)
        buf[31:33] = bytes([0x70,127])
        buf[286:288] = bytes([0xe2,128])
        buf[150:155] = b"\xe8"+pack("<i",160-155)
        buf[500:506] = b"\x0f\x8f"+pack("<i",160-506)
        buf[400:405] = b"\x66\xc7\xf8"+pack("<h",160-405)
        with patch.dict(edges.OWNER,{160:"test"},clear=True):
            self.assertEqual(set(edges.direct_at(buf,0,len(buf))),
                             {(31,160),(286,160),(150,160),(500,160),(401,160)})

    def test_complete_real_region_roster(self):
        self.assertEqual(len(layout.CODE),15)
        self.assertEqual({scope.family(key) for key in layout.CODE},set(scope.ORIGINAL_FAMILIES))
        self.assertTrue(set(edges.ORIGINS).issubset(edges.OWNER))
        for lo,hi in layout.PADDING:
            self.assertEqual({edges.OWNER[k] for k in range(lo,hi)},{"padding"})
            with self.assertRaises(ValueError):
                edges.check_edge(lo-5, lo, {lo})
