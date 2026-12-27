"""Cross-check complete small interleavings without using the scan recurrence."""
from collections import Counter
from fractions import Fraction
from itertools import combinations_with_replacement, product
from random import Random
import unittest

if __package__:
    from .scan_publications import (Outcome, compare, conditions, equivalent, fault, hit,
                                    miss, outcomes, replay, uniform)
else:
    from scan_publications import (Outcome, compare, conditions, equivalent, fault, hit,
                                   miss, outcomes, replay, uniform)


def enumerate_results(rows,sizes,view,faults):
    # Sample all blocks in advance and discard unused suffixes. Every
    # short run extends to at least one such nondecreasing tuple.
    counts = Counter()
    for seq in combinations_with_replacement(range(len(rows)),len(sizes)):
        start = 0
        prefix = ()
        accesses = ()
        for v,size in zip(seq,sizes,strict=True):
            values = rows[v][start:start+size]
            failed = [j for j,x in enumerate(values) if x.kind=="fault"]
            stops = [j for j,x in enumerate(values) if x.kind!="miss"]
            index = (failed if faults=="eager" and failed else stops)
            block = values
            if index and values[index[0]].kind=="fault":
                block = values[index[0]]
            elif index and faults=="ordered":
                block = values[:index[0]+1]
            accesses += ((start,start+size,block),)
            if index:
                lane = index[0]
                prefix += values[:lane+1]
                terminal = values[lane]
                kind,position,label = terminal.kind,start+lane,terminal.label
                break
            start += size
            prefix += values
        else:
            kind,position,label = "end",start,None
        detail = dict(position=None,item=label,prefix=prefix,reads=accesses)[view]
        counts[Outcome(kind,position,detail)] += 1
    return {outcome:Fraction(n,counts.total()) for outcome,n in counts.items()}


class ScanPublications(unittest.TestCase):
    def check(self,history,sizes,view="position",faults="eager"):
        rows = tuple(tuple(row) for row in history)
        args = dict(view=view,faults=faults)
        result = compare(rows,sizes,**args)
        scalar = [1]*len(rows[0])
        expected = [enumerate_results(rows,partition,view,faults) for partition in (scalar,sizes)]
        a,b = map(set,expected)
        if view in ("position","item"):
            for partition,weights in zip((scalar,sizes),expected,strict=True):
                self.assertEqual(uniform(rows,partition,**args),weights)
        self.assertEqual(result["scalar"],a)
        self.assertEqual(result["grouped"],b)
        self.assertEqual(result["only_scalar"],a-b)
        self.assertEqual(result["only_grouped"],b-a)
        self.assertEqual(result["equal"],a==b)
        self.assertEqual(equivalent(rows,sizes,**args),a==b)
        for name,partition,difference in (("scalar",scalar,a-b),("grouped",sizes,b-a)):
            proof = result[name+"_witness"]
            if difference:
                self.assertIn(proof["outcome"],difference)
                self.assertEqual(replay(rows,partition,proof["versions"],**args),proof["outcome"])
            else:
                self.assertIsNone(proof)
        if view!="reads":
            rules = conditions(rows,sizes,**args)
            if any(rules.values()):
                self.assertTrue(result["equal"],(rows,sizes,args,rules,result))
            for key in ("add_only_equal","unique_equal"):
                if rules[key] is not None:
                    self.assertEqual(result["equal"],rules[key])
        if faults=="ordered":
            if view!="reads":
                self.assertFalse(b-a)
            self.assertEqual(a,outcomes(rows,**args))

    def test_exhaust_three_versions_two_positions(self):
        for row in product((miss(),hit(),fault()),repeat=6):
            rows = [row[:2],row[2:4],row[4:]]
            self.check(rows,[2])
            self.check(rows,[2],faults="ordered")

    def test_exhaust_two_groups_three_versions(self):
        for flat in product((miss(),hit()),repeat=9):
            rows = [flat[:3],flat[3:6],flat[6:]]
            self.check(rows,[2,1])
            self.check(rows,[1,2])

    def test_exhaust_visible_prefixes(self):
        alphabet = (miss("a"),miss("b"),hit(),fault())
        for flat in product(alphabet,repeat=6):
            rows = [flat[:3],flat[3:]]
            self.check(rows,[2,1],"prefix")
            self.check(rows,[1,2],"prefix","ordered")

    def test_seeded_labels_and_faults(self):
        rng = Random(27144646)
        alphabet = (miss(0),miss(1),hit("A"),hit("B"),fault(0),fault(1))
        for j in range(140):
            n = rng.randrange(6)
            rows = [rng.choices(alphabet,k=n) for _ in range(rng.randrange(1,5))]
            sizes = [min(3,n-i) for i in range(0,n,3)]
            for view in ("position","item","prefix","reads"):
                self.check(rows,sizes,view,"ordered" if j%2 else "eager")

    def test_monotone_addition_and_deletion(self):
        rows = [[0,0],[1,0],[1,1]]
        self.assertEqual(compare(rows,2)["only_scalar"],{Outcome("hit",1)})
        self.assertFalse(conditions(rows,2)["add_only_equal"])
        self.assertTrue(conditions(rows[::-1],2)["deletion_only"])
        self.assertTrue(compare(rows[::-1],2)["equal"])
        rows = [[0,0],[0,1],[1,1]]
        self.assertTrue(conditions(rows,2)["add_only_equal"])
        self.assertTrue(compare(rows,2)["equal"])
        self.assertFalse(conditions([[0,0],[1,1]],2)["add_only_equal"])

    def test_exhaust_monotone_addition_payloads(self):
        # Each slot is activated once and may change labels thereafter.
        columns = [(miss(),miss(),miss()),(miss(),miss(),hit("A")),
                   (miss(),hit("B"),hit("A")),(miss(),hit("A"),hit("A")),
                   (hit("B"),hit("A"),hit("B"))]
        for selected in product(columns,repeat=3):
            self.check(tuple(zip(*selected,strict=True)),[3],"item")

    def test_unique_match_cross_block(self):
        for positions in product(range(4),repeat=4):
            rows = [[hit(v) if i==p else miss() for i in range(4)] for v,p in enumerate(positions)]
            self.check(rows,[2,2],"item")
        rows = [[0,1,0,0],[1,0,0,0],[0,0,1,0]]
        self.assertFalse(conditions(rows,2)["unique_equal"])
        rows.append([0,1,0,0])
        self.assertTrue(conditions(rows,2)["unique_equal"])

    def test_sorted_versions_and_batched_move(self):
        def find_one(*history):
            return [[hit(x) if x==1 else miss(x) for x in row] for row in history]
        for rows in (find_one([0,1],[1,2]),find_one([0,1],[1,1],[1,2])):
            self.assertTrue(all(sorted(x.label for x in row)==[x.label for x in row] for row in rows))
            self.assertEqual(compare(rows,2)["only_scalar"],{Outcome("end",2)})
        gap = find_one([0,1],[0,2],[1,2])
        self.assertTrue(conditions(gap,2)["unique_single_update"])
        self.assertTrue(compare(gap,2)["equal"])

    def test_labels_prefixes_and_physical_reads(self):
        rows = [[0,hit("old")],[1,hit("new")]]
        self.assertTrue(compare(rows,2)["equal"])
        self.assertEqual(compare(rows,2,view="item")["only_scalar"],{Outcome("hit",1,"new")})
        rows = [[miss(0),0],[miss(1),1]]
        self.assertTrue(compare(rows,2,view="item")["equal"])
        self.assertFalse(compare(rows,2,view="prefix")["equal"])
        self.assertTrue(compare([[1,0]],2,view="prefix")["equal"])
        self.assertFalse(compare([[1,0]],2,view="reads")["equal"])

    def test_same_support_different_probability_and_timing(self):
        rows = [[0,1],[0,0]]
        self.assertTrue(equivalent(rows,2))
        self.assertEqual(uniform(rows)[Outcome("hit",1)],Fraction(1,3))
        self.assertEqual(uniform(rows,2)[Outcome("hit",1)],Fraction(1,2))
        self.assertEqual(replay(rows,1,(0,1)),Outcome("end",2))
        self.assertEqual(replay(rows,2,(0,)),Outcome("hit",1))

    def test_fault_priority(self):
        result = compare([[1,None]],2)
        self.assertEqual(result["only_scalar"],{Outcome("hit",0)})
        self.assertEqual(result["only_grouped"],{Outcome("fault",1)})
        self.assertTrue(compare([[1,None]],2,faults="ordered")["equal"])
        # Both terminal positions can also occur under the other rule.
        # An eager failure still exposes a different logical prefix.
        rows = [[1,0],[1,None],[0,None]]
        self.assertTrue(equivalent(rows,2))
        self.assertFalse(equivalent(rows,2,view="prefix"))
        self.assertFalse(conditions(rows,2)["reverse_order"])

    def test_visible_access_boundaries(self):
        self.assertTrue(equivalent([[1,0,None]],[1,2],view="reads"))
        self.assertFalse(equivalent([[1,0,None],[0,0,None]],[1,2],view="reads"))
        self.assertEqual(replay([[1,0,0]],2,[0],view="reads").detail,
                         ((0,2,(hit(),miss())),))
        self.assertEqual(replay([[1,None,0]],2,[0],view="reads").detail,
                         ((0,2,fault()),))
        self.assertEqual(replay([[1,None,0]],2,[0],view="reads",faults="ordered").detail,
                         ((0,2,(hit(),)),))
        self.assertEqual(replay([[0,0,0]],2,[0,0],view="reads").detail[-1],
                         (2,3,(miss(),)))

    def test_reverse_updates_preserve_prefix_even_with_faults(self):
        rows = [[0,0,0],[0,0,1],[0,None,1],[None,None,1]]
        self.assertTrue(conditions(rows,3,view="prefix")["reverse_order"])
        self.assertTrue(equivalent(rows,3,view="prefix"))
        rows = [[miss("a"),miss("b"),hit("X")],
                [miss("a"),miss("c"),hit("X")],
                [miss("z"),miss("c"),hit("X")]]
        self.assertTrue(conditions(rows,3,view="prefix")["reverse_order"])
        self.assertTrue(equivalent(rows,3,view="prefix"))
        self.assertFalse(equivalent(rows[::-1],3,view="prefix"))

    def test_fixed_miss_labels_lift_item_to_prefix(self):
        rows = [[0,hit("early")],[1,hit("late")]]
        self.assertTrue(conditions(rows,2)["add_only_equal"])
        self.assertFalse(conditions(rows,2,view="prefix")["add_only_equal"])
        self.assertFalse(equivalent(rows,2,view="prefix"))
        rows = [[miss("a"),0],[miss("b"),1]]
        self.assertIsNone(conditions(rows,2,view="prefix")["add_only_equal"])

    def test_large_prefix_language(self):
        # There are at least 2**100 different observed prefixes. The
        # decision procedure never constructs the whole support.
        row = [miss(0)]*200
        history = [row.copy()]
        for i in range(100):
            row[2*i] = miss(1)
            history.append(row.copy())
        self.assertTrue(equivalent(history,2,view="prefix"))
        self.assertFalse(equivalent(history,4,view="prefix"))

    def test_partitions_empty_and_bad_input(self):
        self.assertEqual(outcomes([[]],2),{Outcome("end",0)})
        self.assertEqual(replay([[]],[],()),Outcome("end",0))
        self.assertEqual(outcomes([[0,0,1]],2),outcomes([[0,0,1]],[2,1]))
        for rows,size in (([],1),([[1],[2,3]],1),([[1]],0),([[0]],[1,0]),
                          ([[0]],[]),([[1]],True),([[hit([])]],1)):
            with self.assertRaises(ValueError):
                compare(rows,size)
        for versions in ((1,0),(0,2),(0,),(),(0,0,0)):
            with self.assertRaises(ValueError):
                replay([[0,1],[0,0]],1,versions)


if __name__=="__main__":
    unittest.main()
