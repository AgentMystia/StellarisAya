"""Independent enumeration of labeled threads, without symmetry reduction."""
from collections import Counter
from fractions import Fraction as Q
from itertools import combinations, combinations_with_replacement, product
from math import comb, factorial
import unittest

if __package__:
    from . import counter_schedules as cs
else:
    import counter_schedules as cs


def labeled_paths(loads):
    """Generate every distinguishable complete word with its active-choice mass."""
    remaining = list(loads)
    saved = [None]*len(loads)

    def visit(steps, writes, mass):
        active = [i for i,n in enumerate(remaining) if n]
        if not active:
            yield steps,writes,mass
            return
        for i in active:
            value = saved[i]
            if value is None:
                saved[i] = steps[-1]
                yield from visit(steps+(steps[-1],),writes,mass/len(active))
                saved[i] = None
            else:
                remaining[i] -= 1
                saved[i] = None
                yield from visit(steps+(value+1,),writes+(value+1,),mass/len(active))
                remaining[i] += 1
                saved[i] = value

    yield from visit((0,),(0,),Q(1))


def brute(paths, unit, points, policy):
    result = Counter()
    for steps,writes,active in paths:
        trajectory = steps if unit=="steps" else writes
        observed = tuple(trajectory[i] for i in points)
        result[observed] += active if policy=="active" else Q(1,len(paths))
    return result


def check_witness(loads, initial, target):
    plan = cs.witness(loads,target,initial=initial)
    if plan is None:
        return False
    state = initial
    held, totals = {}, [0]*len(loads)
    for operation,thread,n in plan:
        if operation=="serial":
            if n<=0 or thread in held:
                return False
            state += n
            totals[thread] += n
        elif operation=="read":
            if thread in held or n!=1:
                return False
            held[thread] = state
        elif operation=="write":
            if thread not in held or n!=1:
                return False
            state = held.pop(thread)+1
            totals[thread] += 1
        else:
            return False
        if state>cs.MAX:
            return False
    return not held and state==target and tuple(totals)==tuple(loads)


class CounterSchedules(unittest.TestCase):
    def test_every_small_labeled_path(self):
        for loads in ((), (1,), (0,1,0), (1,1), (1,2), (2,2), (1,1,1), (2,1,1),
                      (1,1,1,1), (2,0,3), (1,2,2)):
            paths = list(labeled_paths(loads))
            n = sum(loads)
            self.assertEqual(sum(p for _,_,p in paths),1)
            self.assertEqual(set(cs.support(loads)),{w[-1] for _,w,_ in paths})
            for policy in ("active","orders"):
                for unit,end in (("writes",n),("steps",2*n)):
                    for points in ((end,),tuple(range(end+1)),tuple(sorted({0,end//2,end}))):
                        expected = brute(paths,unit,points,policy)
                        actual = cs.distribution(loads,stops=points,unit=unit,policy=policy)
                        self.assertEqual(actual,expected,(loads,unit,points,policy))
                last = brute(paths,"writes",(n,),policy)
                for loss in range(n+1):
                    self.assertEqual(cs.endpoint_tail(loads,loss,policy=policy),
                                     {x:p for (x,),p in last.items() if n-x<=loss})

    def test_unknown_stop_indices_count_each_word_once(self):
        for loads in ((1,1),(1,2),(2,2),(1,1,1)):
            paths = list(labeled_paths(loads))
            for policy in ("orders","active"):
                words = brute(paths,"writes",tuple(range(sum(loads)+1)),policy)
                for mode in ("reads","writes"):
                    probabilities = Counter()
                    for word,p in words.items():
                        source = range(1,len(word)) if mode=="writes" else range(len(word))
                        choices = combinations if mode=="writes" else combinations_with_replacement
                        observations = {tuple(word[i] for i in indices) for indices in choices(source,3)}
                        for obs in observations:
                            probabilities[obs] += p
                    for values in product(range(1+sum(loads)),repeat=3):
                        self.assertEqual(cs.compatible(loads,values,mode=mode,policy=policy),
                                         probabilities[values],(loads,policy,mode,values))
        self.assertEqual(cs.compatible((1,1),[0,0,1,1]),1)
        self.assertEqual(cs.compatible((1,1),[1,1],mode="writes"),Q(1,2))
        self.assertEqual(cs.compatible((1,1),[1,1],mode="changes"),1)

    def test_small_laws_and_joint_dependence(self):
        self.assertEqual(cs.distribution((1,1)),{(2,):Q(1,2),(1,):Q(1,2)})
        self.assertEqual(cs.distribution((1,1),policy="orders"),{(2,):Q(1,3),(1,):Q(2,3)})
        self.assertEqual(cs.distribution((2,1)),{(1,):Q(1,16),(2,):Q(9,16),(3,):Q(3,8)})
        joint = cs.distribution((2,2),policy="orders",stops=(2,3))
        self.assertIn((2,1,2),joint)
        self.assertNotIn((2,1,4),joint)
        self.assertTrue(any(c==4 for a,b,c in joint))
        self.assertEqual(cs.distribution((2,1),stops=(1,3),initial=100),
                         {(101,100+x):p for (x,),p in cs.distribution((2,1)).items()})

    def test_constructive_range(self):
        for loads in product(range(5),repeat=4):
            for x in range(sum(loads)+2):
                self.assertEqual(check_witness(loads,7,7+x),x in cs.support(loads),(loads,x))
        self.assertTrue(check_witness((1,cs.MAX-1),0,cs.MAX))
        self.assertTrue(check_witness((cs.MAX//2,cs.MAX//2),0,2))
        for loads in ((1,56),(2,55),(28,29),(19,19,19),(4,)*12+(3,)*3,(1,)*57):
            for x in range(54,58):
                self.assertTrue(check_witness(loads,16777626,16777626+x))

    def test_all_short_stop_subsets(self):
        for loads in ((1,2),(2,2),(1,1,1)):
            paths = list(labeled_paths(loads))
            for n in range(4):
                for points in combinations(range(2*sum(loads)),n):
                    for policy in ("active","orders"):
                        expected=brute(paths,"steps",points+(2*sum(loads),),policy)
                        self.assertEqual(cs.distribution(loads,stops=points,unit="steps",policy=policy),
                                         expected,(loads,points,policy))

    def test_distinct_loads_and_sampling_interpretations(self):
        for policy in ("active","orders"):
            for total in range(2,16):
                maximum=[cs.endpoint_tail((a,total-a),0,policy=policy)[total]
                         for a in range(total//2+1)]
                self.assertTrue(all(p>q for p,q in zip(maximum,maximum[1:])))
            self.assertEqual(cs.compatible((1,2),[2],policy=policy),1)
            self.assertLess(sum(cs.endpoint_tail((1,2),1,policy=policy).values()),1)
        # Same exact no-loss mass under uniformly sampled complete orders,
        # different worker counts and even different endpoint supports.
        x, y = (5,1,1,1), (4,2,2)
        self.assertEqual(cs.endpoint_tail(x,0,policy="orders"),cs.endpoint_tail(y,0,policy="orders"))
        self.assertNotEqual(cs.support(x),cs.support(y))

    def test_barrier_laws_with_identical_total_work(self):
        loads=[(25,0),(0,26),(1,1),(1,1),(1,1)]
        self.assertEqual(tuple(map(sum,zip(*loads))), (28,29))
        for policy,coeffs,total in (("active",(1,3,3,1),8), ("orders",(8,12,6,1),27)):
            law = cs.barrier_distribution(loads,policy=policy,initial=16777626)
            self.assertEqual(law,{16777626+54+k:Q(n,total) for k,n in enumerate(coeffs)})
            self.assertLess(sum(cs.endpoint_tail((28,29),3,policy=policy).values()),Q(1,10**8))
        with self.assertRaises(ValueError):
            cs.barrier_distribution([(1,2),(3,)])
        with self.assertRaises(ValueError):
            cs.barrier_distribution([(1,1),(1,1)],initial=cs.MAX-3)

    def test_two_workers_57_calls(self):
        for policy in ("active","orders"):
            law = cs.distribution((28,29),policy=policy)
            self.assertEqual(set(law),{(x,) for x in range(2,58)})
            self.assertEqual(sum(law.values()),1)
            self.assertEqual(cs.endpoint_tail((29,28),3,policy=policy),
                             {x:law[x,] for x in range(54,58)})
            joint = cs.distribution((28,29),stops=(28,),policy=policy)
            self.assertEqual(len(joint),1515)
            last = Counter()
            for (_,k),p in joint.items():
                last[k,] += p
            self.assertEqual(law,last)
            self.assertEqual(cs.compatible((28,29),[54,55,56,57],policy=policy),law[57,])
            self.assertGreater(cs.compatible((28,29),[54,53,54],policy=policy),0)
            self.assertGreater(cs.compatible((28,29),[54],policy=policy),
                               sum(p for (x,),p in law.items() if x>=54))
            if policy=="orders":
                self.assertEqual(law[57,],Q(comb(57,28),comb(114,56)))
            else:
                # Count serialized paths by the call at which one worker
                # finishes, after which the other runs without competition.
                expected=sum(Q(comb(a+b-1,b),4**(a+b))
                             for a,n in ((28,29),(29,28)) for b in range(n))
                self.assertEqual(law[57,],expected)

    def test_cross_check_with_explicit_joint_states(self):
        for loads in ((2,3,1),(2,2,2),(4,4),(5,1),(1,1,1,1,1)):
            n=sum(loads)
            for policy in ("orders","active"):
                for cut in ((1,2,3,n),(1,n//2,n),(n-1,n)):
                    full=cs._histories(loads,0,policy,cs.MAX_STATES,stops=set(cut))
                    self.assertEqual(cs.distribution(loads,stops=cut,policy=policy),full)
                law=cs._histories(loads,0,policy,cs.MAX_STATES,stops={n})
                for loss in range(n+1):
                    expected={x:p for (x,),p in law.items() if n-x<=loss}
                    self.assertEqual(cs.endpoint_tail(loads,loss,policy=policy),expected)

    def test_symmetric_workers_and_resource_limit(self):
        # All worker quotas are one. The no-loss event has a closed form.
        n=57
        self.assertEqual(cs.endpoint_tail((1,)*n,0),{n:Q(1,factorial(n))})
        self.assertEqual(cs.endpoint_tail((1,)*n,0,policy="orders"),
                         {n:Q(factorial(n)*2**n,factorial(2*n))})
        for stops in ((),(2,),(2,3,4,5)):
            with self.assertRaises(cs.StateLimit):
                cs.distribution((4,4),stops=stops,max_states=3)
        for kwargs in (dict(stops=(2,1)),dict(stops=(3,)),dict(stops=(-1,)),
                       dict(unit="days"),dict(policy="random"),dict(initial=cs.MAX)):
            with self.assertRaises(ValueError):
                cs.distribution((1,1),**kwargs)
        with self.assertRaises(ValueError):
            cs.distribution((1,-1))
        with self.assertRaises(ValueError):
            cs.endpoint_tail((1,2),-1)
        with self.assertRaises(ValueError):
            cs.distribution((1,0),max_states=0)


if __name__=="__main__":
    unittest.main()
