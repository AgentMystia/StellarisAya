from copy import deepcopy
from unittest import TestCase

from . import profile_shapes as shape


def build():
    return {name: dict(stock=[10*i,10*i+9], dispatch=[10*i,10*i+5],
                       helper=[10*i+1000,10*i+1009],unit=(1 if name=="flag" else 4),
                       limit=limit,cursor=cursor)
            for i,(name,(limit,cursor)) in enumerate(shape.SPECS.items(),1)}


class ShapeCounts(TestCase):
    def test_body_edges(self):
        spec = build()
        flag = spec["flag"]["stock"][0]
        r = shape.aggregate(spec,"A",[(flag,shape.mark(128,0,1),3),(flag+8,shape.mark(8,7,1),2),
                        (flag+9,0,7),(flag,shape.mark(128,128,1),4),(flag,shape.INVALID,1)])
        self.assertEqual(shape.audit(r),10)
        self.assertEqual(r["flag"]["lengths"],[[8,2],[128,7]])
        self.assertEqual(r["flag"]["bins"],[0,2,0,0,7,0,0])
        self.assertEqual([r["flag"][k] for k in ("head","body","end","invalid")],[3,2,4,1])
        wrong = deepcopy(r)
        wrong["flag"]["bins"][4] = 8
        with self.assertRaises(ValueError):
            shape.audit(wrong)

    def test_helper_and_width(self):
        spec = build()
        readings = [(10,shape.mark(337*4,0,4),1),(1010,shape.mark(337*4,52,4),11),
                    (1020,shape.mark(4,0,4),1)]
        r = shape.aggregate(spec,"R",readings)
        self.assertEqual(shape.audit(r),13)
        self.assertEqual(r["econ_category"]["sources"],dict(dispatch=1,helper=11))
        self.assertEqual(r["econ_category"]["lengths"],[[337,12]])
        self.assertEqual(shape.mark((2**31-1)*4,0,4),(2**31-1)<<32)
        for n,x in ((0,0),(32,1),(32,36),(34,4),(1<<33,0),(1<<47,4)):
            self.assertEqual(shape.mark(n,x,4),shape.INVALID)
        for pc,word in ((0,1),(10,0),(15,2**32),(19,shape.INVALID),(1040,(4<<32)+5)):
            with self.subTest(pc=pc),self.assertRaises(ValueError):
                shape.aggregate(spec,"R",[(pc,word,1)])
        with self.assertRaises(ValueError):
            shape.aggregate(spec,"A",readings)
        self.assertEqual(shape.header(spec).count(b'return mark('),48)

    def test_no_double_attribution(self):
        spec = build()
        spec["flag"]["helper"] = spec["combine"]["dispatch"]
        with self.assertRaises(ValueError):
            shape.segments(spec,"R")
