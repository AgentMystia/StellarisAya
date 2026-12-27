"""Independent laws, prefix witnesses, and negative controls for composition."""
from collections import Counter
from fractions import Fraction as Q
from itertools import product
import unittest

if __package__:
    from . import observation_bisimulation as ob
else:
    import observation_bisimulation as ob


def probability(model, word):
    """Brute forward enumeration for a reported short distinguishing prefix."""
    start, rows = model
    paths = [(Q(1),start)]
    for symbol in word:
        paths = [(mass*p,t) for mass,s in paths for (e,t),p in rows[s].items() if e==symbol]
    return sum(m for m,_ in paths)


class Composition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = ob.verify()

    def test_fifo_and_branch_mutants(self):
        found = self.result["context"]
        self.assertEqual(found["merged"],dict(equal=True,pairs=2531,choices=7792,
                         raw_states=[3231,2991],commuting_steps=[1340,912]))
        c=found["early"]
        self.assertEqual((c["left"],c["right"]),([1<<40],[0]))
        self.assertLess(c["witness"].index("flag"), c["witness"].index("publish"))
        self.assertEqual(c["witness"][-1],"pointer")
        for key in ("xor","truncate"):
            self.assertEqual(found[key]["witness"][-1],"callback")
            self.assertEqual(found[key]["left"],[])
            self.assertTrue(found[key]["right"])

    def test_silent_divergence_and_internal_observer(self):
        with self.assertRaisesRegex(ValueError,"silent divergence"):
            ob.Machine(0,lambda s:{None:(None,1-s),"observe":(0,s)})
        with self.assertRaisesRegex(ValueError,"observable private move"):
            ob.Machine(0,lambda s:{None:(0,1)})
        with self.assertRaisesRegex(ValueError,"noncommuting"):
            ob.context("merged",see_temp=True)
        # Values from the same state before the private decision. An observer
        # of the provisional result would distinguish the two continuations.
        s=ob.Context(phase="test",flag=1,pointer=0)
        self.assertEqual(s.pointer,0)
        self.assertNotEqual(s.flag|s.pointer,s.pointer)

    def test_termination_and_missing_choice(self):
        def with_fault(s):
            return {} if s else {"finish":("fault",1)}
        def normal(s):
            return {} if s else {"finish":("return",1)}
        a,b=ob.Machine(0,normal),ob.Machine(0,with_fault)
        self.assertEqual(a.compare(b)["witness"],["finish"])
        dead=ob.Machine(0,lambda s:{})
        self.assertEqual(dead.compare(a)["right"],["return"])
        self.assertEqual(a.compare(dead)["right"],[])

    def test_cycle_and_scheduler_probabilities(self):
        rates=self.result["scheduling"]
        self.assertTrue(rates["boundary"]["equal"])
        normalized=rates["boundary_uniform"]
        self.assertEqual(normalized["prefixes"],dict(equal=True,rank=13,dimension=36))
        expected={54:"1/8",55:"3/8",56:"3/8",57:"1/8"}
        self.assertEqual(normalized["increments"],[expected,expected])
        elementary=rates["elementary_uniform"]
        self.assertEqual(elementary["both_counted"],["5/16","3/8"])
        mismatch=elementary["prefixes"]
        self.assertFalse(mismatch["equal"])
        self.assertEqual(mismatch["witness"],[("read-A",0),("read-B",0)])
        for delay,side in ((2,"left"),(1,"right")):
            graph=ob.counter_race(delay)
            actual=probability(graph.kernel(private_first=False),mismatch["witness"])
            self.assertEqual(actual,Q(mismatch[side]))
        for delay in range(9):
            graph=ob.counter_race(delay)
            # Both writes count iff one worker finishes before the other loads.
            # The exclusive cases are BB or A repeated delay+2 times.
            both=Q(1,4)+Q(1,2**(delay+2))
            self.assertEqual(ob.race_distribution(graph,False),{2:both,1:1-both})
            self.assertEqual(ob.race_distribution(graph,True),{2:Q(1,2),1:Q(1,2)})

    def test_correlated_histories(self):
        routes=self.result["routes"]
        self.assertTrue(routes["positive_matches_fixed"])
        self.assertTrue(routes["common_layout"]["equal"])
        r=routes["redraw_control"]
        self.assertEqual(r["witness"],[r["witness"][0]]*2)
        self.assertEqual((r["left"],r["right"]),("1/3","1/9"))
        # The two kernels give identical masses on every single output.
        samples=[ob.route_kernel({True:"a",False:"b"},Q(1,3),sticky=v) for v in (True,False)]
        for word in ("a","b"):
            self.assertEqual(probability(samples[0],word),probability(samples[1],word))
        self.assertEqual(probability(samples[0],"ab"),0)
        self.assertEqual(probability(samples[1],"ab"),Q(2,9))

    def test_different_hidden_states_and_invalid_kernel(self):
        simple=0,{0:{("a",0):Q(1,2),("b",0):Q(1,2)}}
        split=0,{0:{("a",1):Q(1,2),("b",1):Q(1,2)},1:simple[1][0]}
        self.assertTrue(ob.prefix_probabilities(simple,split)["equal"])
        for invalid in ({("a",0):Q(1,2)}, {("a",0):1.0}, {("a",1):1},
                        {("a",0):Q(2),("b",0):Q(-1)}):
            with self.assertRaises(ValueError):
                ob.prefix_probabilities(simple,(0,{0:invalid}))

    def test_worker_constraints_and_marker_orders(self):
        report=self.result["worker_evidence"]
        self.assertEqual(Counter(report["deltas"].values()),{57:2,56:1,55:1,54:2})
        pairs=report["comparisons"]
        self.assertEqual(pairs["A1-P2 global"],dict(predicted={"at_least":315},measured=1784))
        self.assertEqual(pairs["P1-A2 global"]["predicted"]["first"],304)
        for key in ("A1-P2 controllers","P1-A2 controllers"):
            self.assertEqual(pairs[key]["predicted"]["first"],234)
            self.assertEqual(pairs[key]["measured"],234)
        self.assertEqual(self.result["marker"],dict(orders=30,different=2,read_one=["11/15","2/3"]))

    def test_integer_clock_arcs(self):
        # Exhaust start phases independently, including wrap, coincident
        # endpoints, empty requests, and offsets one or more whole seconds apart.
        for period in range(1,9):
            for a,b in product(range(2*period+1), repeat=2):
                requests=[(a,b),(a+period+1,b+2),(a+period+3,b+period+6)]
                counts=Counter()
                for phase in range(period):
                    for i,(x,y) in enumerate(requests):
                        if (phase+x)//period != (phase+y)//period:
                            counts[i]+=1
                            break
                actual=ob.clock_phases(period,requests)
                self.assertEqual(actual["first"],dict(counts))
                self.assertEqual(actual["same"],period-sum(counts.values()))
                self.assertEqual(counts[0],min(period,abs(a-b)))
        self.assertEqual(ob.clock_phases(10**9,[])["same"],10**9)
        self.assertEqual(ob.clock_phases(10**9,[(10**9,10**9-1)])["first"],{0:1})
        self.assertEqual(self.result["synthetic_clock_different_phases_per_1000"],{1000:5,1010:265})
        for bad in ((0,[]),(5,[(1.2,3)]),(5,[(2,4),(2,3)]),(5,[(-1,2)])):
            with self.assertRaises(ValueError):
                ob.clock_phases(*bad)

    def test_offsets_conditioned_on_recorded_seconds(self):
        for phase in range(10):
            source=[1,5,8,11,19,40]
            seconds=[(100+phase+t)//10 for t in source]
            for trial in (source,[0,4,7,9,10,40],[2,5,9,19,22,24]):
                trace=list(zip(source,trial,seconds,strict=True))
                result=ob.replay_window(10,trace)
                possible,shared,first=[],[],Counter()
                for t in range(80,121):
                    if all((t+a)//10==v for a,_,v in trace):
                        possible.append(t)
                        for i,(_,b,v) in enumerate(trace):
                            if (t+b)//10!=v:
                                first[i]+=1
                                break
                        else:
                            shared.append(t)
                self.assertEqual(list(range(*result["source"])),possible)
                self.assertEqual(list(range(*(result["shared"] or (0,0)))),shared)
                self.assertEqual(dict(first),result["first"])
        for bad in ([],[(1,2,3),(1,4,5)],[(1,2,3),(2,1,3)]):
            with self.assertRaises(ValueError):
                ob.replay_window(10,bad)


if __name__=="__main__":
    unittest.main()
