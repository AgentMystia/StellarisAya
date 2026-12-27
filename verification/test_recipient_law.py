"""Compare full no-loss laws with explicit labelled-order enumeration."""
from collections import Counter
from fractions import Fraction
from itertools import combinations_with_replacement
from unittest import TestCase

from . import recipient_law as law
from .opening_assignment import archive


def explicit(work):
    def all_orders(prefix,tasks):
        if not any(tasks):
            yield prefix
        for i,w in enumerate(tasks):
            if w:
                yield from all_orders(prefix+(w[0],),tasks[:i]+[w[1:]]+tasks[i+1:])
    return Counter(all_orders((),list(work)))


class Law(TestCase):
    def test_enumerated_histograms(self):
        for examples in ([[],[[],[]]], [["abc"],["ab","c"],["a","bc"],["ac","b"],["a","b","c"]],
                         [["aabc"],["a","abc"],["c","baa"],["a","ab","c"],["aa","c","b"],
                          ["ab","ac"],["a","ca","b"],["a","a","b","c"]],
                         [["abcaa"],["aa","a","bc"],["bc","aa","a"],["ba","ca","a"],
                          ["a","ac","ab"],["ac","aab"],["a","c","a","a","b"]]):
            for l,r in combinations_with_replacement(examples,2):
                a,b=explicit(l),explicit(r)
                support=set(a)|set(b)
                known=Counter((a[w],b[w]) for w in support)
                delta=sum(abs(Fraction(a[w],a.total())-Fraction(b[w],b.total())) for w in support)/2
                for separate in (True,False):
                    row=law.compare(l,r,separate=separate)
                    self.assertEqual(row["total_variation"],[delta.numerator,delta.denominator])
                    self.assertEqual(row["intersection"],len(set(a)&set(b)))
                    self.assertEqual(row["left_only"],len(set(a)-set(b)))
                    self.assertEqual(row["right_only"],len(set(b)-set(a)))
                    self.assertEqual({(x,y):n for x,y,n in row["classes"]},known)
                    for v in row["witnesses"].values():
                        k=v["recipient"]
                        self.assertEqual(v["realizations"],[a[k],b[k]])

    def test_shared_word_has_different_masses(self):
        # Four projected orders are shared. A fifth, aabb, would
        # violate the second worker's b-before-a restriction on the right.
        x=law.compare(["ab","a","b"],["ab","ba"])
        self.assertEqual((x["left"],x["right"],x["intersection"]),(5,4,4))
        self.assertEqual(x["witnesses"]["left"]["recipient"],tuple("aabb"))
        self.assertEqual(x["witnesses"]["shared_weight"]["difference"],[-1,12])
        self.assertEqual(x["total_variation"],[5,12])
        self.assertFalse(x["same_law"])

    def test_repeated_workers(self):
        n=32
        r=law.compare(["a"]*n,["a"*n])
        self.assertEqual(r["shuffles"],[law.factorial(n),1])
        self.assertEqual(r["total_variation"],[0,1])
        self.assertEqual(r["intersection"],1)
        with self.assertRaisesRegex(ValueError,"workload"):
            law.compare(["ab"],["ac"])

    def test_earlier_57_calls(self):
        logs=archive("opening-stores")
        m=archive("v28m-opening-calls")
        p=[law.annual([logs["runs"][i],logs["runs"][j]],m)[0] for i,j in ((2,3),(0,4),(2,4))]
        self.assertEqual(p[0]["intersection"],3195439541019505216611761146560000)
        self.assertTrue(p[0]["same_law"])
        self.assertEqual(p[1]["intersection"],0)
        self.assertEqual(p[1]["total_variation"],[1,1])
        self.assertEqual(p[2]["intersection"],3045574287748097002259343121140000)
        self.assertEqual(p[2]["total_variation"],[314202936436523,445244288088600])
