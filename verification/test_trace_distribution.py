"""Independent path enumeration and damage controls for the linear certificates."""
from collections import defaultdict
from copy import deepcopy
from fractions import Fraction as Q
from itertools import product
import json
from random import Random
import unittest

if __package__:
    from .observation_bisimulation import counter_race, prefix_probabilities
    from .trace_distribution import (Machine, adaptive, compare, examples, observations_2311,
                                     private_responses, probability, verify, year_model)
else:
    from observation_bisimulation import counter_race, prefix_probabilities
    from trace_distribution import (Machine, adaptive, compare, examples, observations_2311,
                                    private_responses, probability, verify, year_model)


def enumerate_paths(machine, length):
    """Keep every hidden path separate up to the specified depth."""
    paths = [(s,(),q) for s,q in machine.initial.items()]
    for _ in range(length+1):
        layer = defaultdict(Q)
        following = []
        for s,w,p in paths:
            layer[w,machine.status[s]] += p
            for a,edges in machine.rows[s].items():
                for o,t,q in edges:
                    following.append((t,w+((a,o),),p*q))
        yield dict(layer)
        paths = following


def brute_force(left, right):
    classes = set(left.status.values()) | set(right.status.values())
    limit = len(left.states)+len(right.states)-len(classes)
    for i,(p,q) in enumerate(zip(enumerate_paths(left,limit),enumerate_paths(right,limit),strict=True)):
        if p != q:
            return i, p, q
    return None


def simple(output="x", *, terminal=None):
    if terminal is not None:
        return Machine(["step"], {"a":1}, {"a":{"step":[(output,"z",1)]}},
                       terminal={"z":terminal})
    return Machine(["step"], {"a":1}, {"a":{"step":[(output,"a",1)]}})


class Distribution(unittest.TestCase):
    def check(self, left, right):
        decision = brute_force(left,right)
        proof = json.loads(json.dumps(compare(left,right)))
        self.assertTrue(verify(left,right,proof))
        self.assertEqual(proof["equal"],decision is None)
        if decision is not None:
            depth, a, b = decision
            self.assertEqual(len(proof["word"]),depth)
            key = tuple(map(tuple,proof["word"])),proof["status"]
            self.assertEqual(proof["left"],str(a.get(key,0)))
            self.assertEqual(proof["right"],str(b.get(key,0)))

    def test_exhaust_two_state_deterministic_pairs(self):
        systems = []
        choices = tuple(product(("x","y"),("a","b")))
        for a,b in product(choices, repeat=2):
            rows = {"a":{"step":[(*a,1)]},"b":{"step":[(*b,1)]}}
            systems.append(Machine(["step"],{"a":1},rows))
        for a,b in product(systems,repeat=2):
            self.check(a,b)

    def test_exact_two_input_random_mixtures(self):
        rng = Random(27144646)
        def build():
            live = ("a","b")
            stops = {"z":"finished"} if rng.randrange(2) else {}
            all_states = live+tuple(stops)
            def row():
                w = rng.randrange(1,8)
                return [(rng.choice(("x","y")),rng.choice(all_states),Q(n,8)) for n in (w,8-w)]
            return Machine(["L","R"],{"a":Q(3,7),"b":Q(4,7)},
                           {k:{"L":row(),"R":row()} for k in live},terminal=stops)
        for _ in range(55):
            a,b = build(),build()
            self.check(a,b)
            self.check(a,a)

    def test_old_single_input_kernels(self):
        def controlled(kernel):
            initial,rows = kernel
            return Machine(["next"],{repr(initial):1},
                           {repr(s): {"next":[(repr(o),repr(t),q) for (o,t),q in edges.items()]}
                            for s,edges in rows.items()})
        for public_first in (True,False):
            pair = [counter_race(d).kernel(private_first=public_first) for d in (2,1)]
            machines = [controlled(m) for m in pair]
            old = prefix_probabilities(*pair)
            new = compare(*machines)
            self.assertEqual(new["equal"],public_first)
            self.assertTrue(verify(*machines,new))
            self.assertEqual(old["equal"],new["equal"])
            if public_first:
                self.assertEqual((new["rank"],new["dimension"]),(13,36))
            else:
                self.assertEqual(len(new["word"]),len(old["witness"]))

    def test_terminal_and_initial_observations(self):
        a,b,c = simple(terminal="exit"),simple(terminal="fault"),simple()
        for x,y in ((a,b),(a,c),(a,a)):
            self.check(x,y)
        word = [("step","x")]
        self.assertEqual(probability(a,word,"exit"),1)
        self.assertEqual(probability(a,word),0)
        self.assertEqual(probability(a,word+word,"exit"),0)
        self.assertEqual(probability(c,word+word),1)
        stopped = Machine([],{"s":"1/3","t":"2/3"},{},terminal={"s":"won","t":"lost"})
        other = Machine([],{"s":1},{},terminal={"s":"won"})
        self.check(stopped,other)
        self.assertEqual(compare(stopped,other)["word"],[])
        self.assertEqual(adaptive(stopped,None,5),{((),"won"):Q(1,3),((),"lost"):Q(2,3)})
        mixed = Machine(["a"],{"l":"1/2","s":"1/2"},
                        {"l":{"a":[("x","s",1)]}},terminal={"s":"done"})
        self.assertEqual(adaptive(mixed,lambda w:{"a":1},10),
                         {((),"done"):Q(1,2),((("a","x"),),"done"):Q(1,2)})

    def test_depth_bound_tight(self):
        # n active states against a single-state loop. The first n-1
        # observations agree, then the last state emits another symbol.
        n = 12
        chain = Machine(["step"],{"0":1},
                        {str(i):{"step":[("x" if i<n-1 else "y",str(min(n-1,i+1)),1)]}
                         for i in range(n)})
        self.check(chain,simple())
        self.assertEqual(len(compare(chain,simple())["word"]),n)

    def test_arbitrarily_small_rational_separation(self):
        d = 10**90+7
        left = Machine(["step"],{"a":1},{"a":{"step":[("x","a","1/5"),("x","a","4/5")]}})
        right = Machine(["step"],{"a":1},
                        {"a":{"step":[("x","a",Q(d-1,d)),("y","a",Q(1,d))]}})
        self.check(left,right)
        self.assertEqual(probability(right,[("step","y")]),Q(1,d))
        self.assertTrue(compare(left,simple())["equal"])

    def test_private_probability_loops(self):
        folded = private_responses({
            "A":[("x","active","1/2"),(None,"B","1/2")],
            "B":[(None,"A","1/3"),("y","stop","2/3")]})
        self.assertEqual(folded["A"],[("x","active",Q(3,5)),("y","stop",Q(2,5))])
        self.assertEqual(folded["B"],[("x","active",Q(1,5)),("y","stop",Q(4,5))])
        d = 10**100
        almost_closed = private_responses({"A":[(None,"A",Q(d-1,d)),("exit","t",Q(1,d))]})
        self.assertEqual(almost_closed,{"A":[("exit","t",1)]})
        with self.assertRaisesRegex(ValueError,"silent nontermination"):
            private_responses({"A":[("ok","s","1/2"),(None,"B","1/2")],
                               "B":[(None,"C",1)],"C":[(None,"B",1)]})
        with self.assertRaises(ValueError):
            private_responses({"A":[(None,"B",1)]})

    def test_invalid_model_inputs(self):
        for q in (0,True,1.0,1.5,-1,"1/0","0.99999999999999999999"):
            with self.assertRaises(ValueError):
                Machine(["a"],{"s":1},{"s":{"a":[("x","s",q)]}})
        for rows in ({"s":{}},{"s":{"a":[]}},{"s":{"a":[("x","missing",1)]}}):
            with self.assertRaises(ValueError):
                Machine(["a"],{"s":1},rows)
        with self.assertRaises(ValueError):
            Machine(["a"],{"s":1},{"s":{"a":[("x","s",1)]}},terminal={"s":"done"})
        with self.assertRaises(ValueError):
            compare(simple(),Machine(["other"],{"t":1},{},terminal={"t":"stopped"}))
        with self.assertRaises(ValueError):
            adaptive(simple(),lambda w:{"step":Q(2,3)},2)

    def test_damage_and_omission(self):
        a,b = simple(),simple("y")
        yes,no = compare(a,a),compare(a,b)
        with self.assertRaisesRegex(ValueError,"not closed"):
            verify(a,b,yes)
        for key,value in (("rank",0),("pivots",[False]),("inverse",[["1/2"]]),
                          ("dimension",3),("words",[[["step","z"]]]),("equal",1)):
            damaged = deepcopy(yes)
            damaged[key] = value
            with self.assertRaises(ValueError):
                verify(a,a,damaged)
        for key,value in (("word",[]),("left","0"),("right","1"),("status","forged")):
            damaged = deepcopy(no)
            damaged[key] = value
            with self.assertRaises(ValueError):
                verify(a,b,damaged)
        end = simple(terminal="ok")
        proof = compare(end,end)
        with self.assertRaisesRegex(ValueError,"mass differs"):
            verify(end,simple(terminal="failed"),proof)
        # A reachable terminal-only subspace is closed but omits the start.
        incomplete = dict(equal=True,dimension=4,rank=1,words=[[["step","x"]]],
                          pivots=[1],inverse=[["1"]])
        with self.assertRaisesRegex(ValueError,"initial row"):
            verify(end,end,incomplete)


class Histories2311(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.labels = observations_2311()
        cls.cases = examples(cls.labels)

    def test_matched_observations(self):
        self.assertEqual([self.labels[tag]["july"] for tag in ("A1","A2","O1","RA2")],
                         [[4,35871873],[4,35881574],[2,35856466],[2,35865320]])
        self.assertEqual(self.labels["A1"]["end"],[0,50475419])
        self.assertEqual(self.labels["A2"]["end"],[0,50390925])
        self.assertEqual(self.labels["O1"],self.labels["RA1"])
        self.assertTrue(self.labels["O2"]["order_changed"])
        self.assertNotEqual(self.labels["O1"]["visible"],self.labels["O2"]["visible"])

    def test_all_certificates(self):
        for name,(a,b) in self.cases.items():
            proof = json.loads(json.dumps(compare(a,b)))
            self.assertTrue(verify(a,b,proof))
            self.assertEqual(proof["equal"],name in ("hidden_paths","july_omitted","order_omitted"))
        a,b = self.cases["hidden_paths"]
        proof = compare(a,b)
        self.assertEqual((proof["rank"],proof["dimension"]),(6,15))
        self.assertEqual((len(a.states),len(b.states)),(7,8))
        for pauses in (0,1,2,99,200):
            w = [("Return","accepted")]+[("pause","paused")]*pauses
            w += [("advance","2311.07.01/4/35871873")]
            self.assertEqual(probability(a,w),Q(2,5))
            self.assertEqual(probability(b,w),Q(2,5))

    def test_same_marginals_different_pairing(self):
        left,right = self.cases["independent_redraw"]
        event = [("Return","accepted")]
        jul = [("advance","2311.07.01/4/"+str(v)) for v in (35871873,35881574)]
        end = [("advance","2312.01.01/0/"+str(v)) for v in (50475419,50390925)]
        for model in (left,right):
            self.assertEqual([probability(model,event+[j]) for j in jul],[Q(2,5),Q(3,5)])
            last = [sum(probability(model,event+[j,e],"annual") for j in jul) for e in end]
            self.assertEqual(last,[Q(2,5),Q(3,5)])
        self.assertEqual(probability(left,event+[jul[0],end[1]],"annual"),0)
        self.assertEqual(probability(right,event+[jul[0],end[1]],"annual"),Q(6,25))

    def test_adaptive_quit_and_random_pause(self):
        def policy(history):
            if not history:
                return {"Return":1}
            if history[-1][1] == "2311.07.01/4/35881574":
                return {"quit":1}
            if history[-1][1] in ("accepted","paused"):
                return {"advance":"3/4","pause":"1/4"}
            return {"advance":1}

        a,b = self.cases["hidden_paths"]
        for horizon in (0,1,2,3,8,15):
            output = adaptive(a,policy,horizon)
            self.assertEqual(output,adaptive(b,policy,horizon))
            self.assertEqual(sum(output.values()),1)
            for (history,status),mass in output.items():
                choice = Q(1)
                for i,(action,_) in enumerate(history):
                    choice *= Q(policy(history[:i])[action])
                self.assertEqual(mass,choice*probability(a,history,status))
        a,b = self.cases["independent_redraw"]
        def immediate(history):
            return {"advance":1} if len(history)==1 else policy(history)
        pa,pb = adaptive(a,immediate,3),adaptive(b,immediate,3)
        self.assertEqual(sum(p for (w,s),p in pa.items() if s=="quit"),Q(3,5))
        self.assertEqual(sum(p for (w,s),p in pb.items() if s=="quit"),Q(3,5))
        self.assertEqual(sum(p for (w,s),p in pa.items() if w[-1][1].endswith("50390925")),0)
        self.assertEqual(sum(p for (w,s),p in pb.items() if w[-1][1].endswith("50390925")),Q(6,25))

    def test_order_id_projection_alone_suffices(self):
        a,b = [year_model(self.labels,mode,view="checkpoints") for mode in ("order_a","order_b")]
        proof = compare(a,b)
        self.assertFalse(proof["equal"])
        self.assertTrue(verify(a,b,proof))
        prefix = [("Return","accepted"),("advance","2311.07.01/2/35856466")]
        self.assertEqual(probability(a,prefix),probability(b,prefix))
        end = prefix+[("advance","2312.01.01/0/50475419/fleet.order_id")]
        self.assertEqual(probability(a,end,"annual"),Q(1,5))
        self.assertEqual(probability(b,end,"annual"),Q(3,10))

    def test_one_unobserved_branch_changes_only_after_pause(self):
        a,b = self.cases["hidden_paths"]
        rows = {s:dict(edges) for s,edges in b.rows.items() if b.status[s] is None}
        rows["x"]["pause"] = [("paused","x",1)]
        changed = Machine(b.inputs,b.initial,rows,
                          terminal={s:k for s,k in b.status.items() if k is not None})
        proof = compare(a,changed)
        self.assertTrue(verify(a,changed,proof))
        self.assertFalse(proof["equal"])
        self.assertEqual([a for a,_ in proof["word"]],["Return","pause","advance"])
        self.assertEqual((proof["left"],proof["right"]),("2/5","11/30"))


if __name__=="__main__":
    unittest.main()
