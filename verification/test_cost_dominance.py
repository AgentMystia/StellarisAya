"""Small exhaustive paths, arithmetic checks, and certificate damage controls."""
from copy import deepcopy
from fractions import Fraction as Q
from itertools import product
import json
import unittest

if __package__:
    from .cost_dominance import (Machine, annual_example, arithmetic_example, compare,
                                 strict_together, verify, verify_together)
else:
    from cost_dominance import (Machine, annual_example, arithmetic_example, compare,
                                strict_together, verify, verify_together)


def pair(rows,marks,stops=None):
    """Encode signed edge differences by nonnegative costs on each side."""
    def system(sign):
        active = {s:{a:(t,o,[max(0,sign*cost)]) for a,(t,o,cost) in choices.items()}
                  for s,choices in rows.items()}
        return Machine("a",["work"],active,checkpoints=marks,terminal=stops)
    return system(-1),system(1)


def enumerate_small(rows,mode):
    """All walks for a two-state system, with b as the sole checkpoint.

    A simple prefix, a simple repeatable cycle, and a simple suffix have
    combined length at most 3*n. Without a positive cycle, deleting cycles
    gives the maximum. Under nonincrease, one negative cycle suffices to
    produce a strict saving if no simple task is strictly cheaper.
    """
    reachable = {"a"}
    for _ in range(2):
        reachable |= {t for s in reachable for t,_,_ in rows[s].values()}
    starts = reachable if mode in ("segments","anywhere") else {"a"}
    costs = []
    infinite_gain = False

    def walk(s,path,value,pump):
        nonlocal infinite_gain
        for target,_,change in rows[s].values():
            end = value+change
            repeats = pump or any(u==target and old<end for u,old in path)
            if mode in ("prefix","anywhere") or target=="b":
                costs.append(end)
                infinite_gain |= repeats
            if len(path)<5 and (mode!="segments" or target!="b"):
                walk(target,path+[(target,end)],end,repeats)
    for s in starts:
        walk(s,[],0,False)

    def forever(silent):
        states = reachable
        for _ in range(2):
            states = {t for s in states for t,o,_ in rows[s].values()
                      if t!="b" and (not silent or not o)}
        return bool(states)
    if not costs:
        verdict = "empty"
    elif infinite_gain or max(costs)>0:
        verdict = "regression"
    elif min(costs)<0:
        verdict = "dominates"
    else:
        verdict = "equal"
    return (verdict,None if infinite_gain or not costs else max(costs),
            forever(True),forever(False))


class CostDominance(unittest.TestCase):
    def checked(self,a,b,**scope):
        report = json.loads(json.dumps(compare(a,b,**scope)))
        self.assertTrue(verify(a,b,report,**scope))
        return report

    def test_exhaust_two_states(self):
        choices = list(product(("a","b"),(-1,0,1)))
        for steps in product(choices,repeat=4):
            rows = {s:{"silent":(steps[i][0],(),steps[i][1]),
                       "visible":(steps[i+1][0],"tick",steps[i+1][1])}
                    for i,s in ((0,"a"),(2,"b"))}
            machines = pair(rows,{"b":"task"})
            for mode in ("prefix","complete","segments","anywhere"):
                expected,maximum,silent,loop = enumerate_small(rows,mode)
                report = self.checked(*machines,mode=mode)
                self.assertEqual(report["verdict"],expected,(rows,mode))
                self.assertEqual("cycle" in report["progress"]["silent"],silent)
                self.assertEqual("cycle" in report["progress"]["no_completion"],loop)
                if report["bounds"]:
                    cost = report["bounds"]["work"]
                    self.assertEqual(cost.get("maximum"),None if maximum is None else str(maximum))
                    self.assertEqual(cost["kind"]=="unbounded",maximum is None)

    def test_early_savings_cannot_mask_a_later_task(self):
        machines = pair({"a":{"first":("b","first",-10)},"b":{"second":("z","second",8)}},
                        {"b":"first","z":"second"},{"z":"done"})
        whole = self.checked(*machines,mode="complete")
        self.assertEqual(whole["verdict"],"dominates")
        self.assertEqual(whole["bounds"]["work"]["maximum"],"-2")
        each = self.checked(*machines)
        self.assertEqual(each["verdict"],"regression")
        self.assertEqual(each["bounds"]["work"]["task"]["entry"],["first"])
        self.assertEqual(each["bounds"]["work"]["maximum"],"8")
        last = self.checked(*machines,checkpoints=["second"])
        self.assertEqual(last["bounds"]["work"]["maximum"],"-2")
        self.assertEqual(self.checked(*machines,mode="prefix")["verdict"],"dominates")
        self.assertEqual(self.checked(*machines,mode="anywhere")["verdict"],"regression")
        with self.assertRaises(ValueError):
            verify(*machines,whole)

    def test_unbounded_cycle_with_delayed_loss(self):
        budget = 10**40
        machines = pair({"a":{"budget":("b",(),-budget)},
                         "b":{"loop":("b",(),Q(1,3)),"exit":("z","done",0)}},
                        {"z":"year"},{"z":"ok"})
        report = self.checked(*machines)
        bound = report["bounds"]["work"]
        self.assertEqual(bound["kind"],"unbounded")
        self.assertEqual(bound["task"]["repeat"],3*budget+1)
        self.assertEqual(bound["task"]["cycle"],["loop"])
        self.assertEqual(bound["task"]["tail"],["exit"])
        self.assertIn("cycle",report["progress"]["silent"])
        damaged = deepcopy(report)
        task = damaged["bounds"]["work"]["task"]
        task["repeat"] -= 1
        task["right"] = task["left"]
        with self.assertRaises(ValueError):
            verify(*machines,damaged)
        task["repeat"] += 2
        task["right"] = [str(budget+Q(2,3))]
        with self.assertRaisesRegex(ValueError,"first positive"):
            verify(*machines,damaged)

    def test_tight_edges_and_strict_slack(self):
        for change in (0,Q(-1,7)):
            machines = pair({"a":{"pay":("b",(),3)},
                             "b":{"loop":("b","waiting",change),"end":("z","ok",-3)}},
                            {"z":"done"},{"z":"ok"})
            report = self.checked(*machines)
            bound = report["bounds"]["work"]
            self.assertEqual(bound["maximum"],"0")
            self.assertEqual(report["verdict"],"equal" if change==0 else "dominates")
            self.assertIn("cycle",report["progress"]["no_completion"])
            self.assertIn("rank",report["progress"]["silent"])
            if change:
                self.assertEqual(bound["saving"]["head"],["pay","loop","end"])
                damaged = deepcopy(report)
                damaged["bounds"]["work"]["saving"] = None
                with self.assertRaisesRegex(ValueError,"omitted"):
                    verify(*machines,damaged)

    def test_hidden_cost_cycle_without_exit_and_unreachable_states(self):
        rows = {"a":{"done":("z","finished",-1),"lost":("b",(),0)},
                "b":{"stall":("b",(),1)},
                "outside":{"bad":("outside","forever",999)}}
        machines = pair(rows,{"z":"year"},{"z":"finished"})
        report = self.checked(*machines)
        self.assertEqual(report["verdict"],"dominates")
        self.assertEqual(report["product"]["unreachable"],[["outside"],["outside"]])
        self.assertEqual(report["domain"],[None,["z","z"]])
        self.assertIn("cycle",report["progress"]["silent"])
        prefix = self.checked(*machines,mode="prefix")
        self.assertEqual(prefix["bounds"]["work"]["kind"],"unbounded")
        # Alignment must include reachable branches unable to finish a task.
        other = deepcopy(rows)
        other["b"]["stall"] = ("b","changed",1)
        mismatch = self.checked(machines[0],pair(other,{"z":"year"},{"z":"finished"})[1])
        self.assertEqual(mismatch["witness"]["prefix"],["lost"])
        self.assertEqual(mismatch["witness"]["kind"],"outputs")

    def test_empty_domain_and_unfinished_terminal(self):
        machines = pair({"a":{"fail":("z","cancelled",4)}},{"unreachable":"year"},
                        {"z":"cancel","unreachable":"done"})
        result = self.checked(*machines)
        self.assertEqual(result["verdict"],"empty")
        self.assertFalse(result["bounds"])
        self.assertEqual(result["product"]["unfinished_stops"],[["z","z"]])
        self.assertEqual(self.checked(*machines,mode="prefix")["verdict"],"regression")
        initial = Machine("z",["cost"],{},terminal={"z":"ok"},checkpoints={"z":"mark"})
        for mode in ("prefix","complete","segments","anywhere"):
            self.assertEqual(self.checked(initial,initial,mode=mode)["verdict"],"empty")

    def test_alignment_and_mismatch_witness(self):
        original = Machine("a",["work"],{"a":{"go":("z",("x","y"),[1])}},
                           terminal={"z":"done"},checkpoints={"z":"task"})
        def variant(*,key="go",events=("x","y"),end="done",checkpoint="task"):
            return Machine("b",["work"],{"b":{key:("stop",events,[0])}},
                           terminal={"stop":end},checkpoints={"stop":checkpoint})
        self.assertEqual(self.checked(original,variant())["verdict"],"dominates")
        for kind,candidate in (("outputs",variant(events=("y","x"))),
                               ("choices",variant(key="not go")),
                               ("terminal",variant(end="error")),
                               ("checkpoints",variant(checkpoint="other"))):
            report = self.checked(original,candidate)
            self.assertEqual(report["verdict"],"mismatch")
            self.assertEqual(report["witness"]["kind"],kind)
            report["witness"]["prefix"].append("not a path")
            with self.assertRaises(ValueError):
                verify(original,candidate,report)

    def test_certificate_damage(self):
        machines = arithmetic_example()
        proof = self.checked(*machines)
        for k,v in (("maximum","-3"),("potential",["0"]),("saving",None)):
            wrong = deepcopy(proof)
            wrong["bounds"]["divisions"][k] = v
            with self.assertRaises(ValueError):
                verify(*machines,wrong)
        for i in range(3):
            wrong = deepcopy(proof)
            if i==0:
                wrong["bounds"]["divisions"]["potential"][1] = "-1000"
            elif i==1:
                wrong["progress"]["no_completion"]["rank"] = [0]*len(wrong["product"]["pairs"])
            else:
                wrong["bounds"]["divisions"]["task"]["right"] = ["0"]
            with self.assertRaises(ValueError):
                verify(*machines,wrong)

    def test_arithmetic_units_and_reset(self):
        pair = arithmetic_example()
        prefix = self.checked(*pair,mode="prefix")
        self.assertEqual(prefix["bounds"]["divisions"]["maximum"],"1")
        report = self.checked(*pair)
        self.assertEqual(report["verdict"],"dominates")
        self.assertEqual(report["bounds"]["divisions"]["maximum"],"-2")
        multi = self.checked(*arithmetic_example(include_products=True))
        self.assertEqual(multi["verdict"],"regression")
        self.assertEqual(multi["bounds"]["products"]["maximum"],"5")
        self.assertEqual(multi["bounds"]["divisions"]["maximum"],"-2")

    def test_matched_measured_ledger(self):
        for baseline,values in (("A",[-2622,-2416,-1119,-3468]),("R",[12040,12636,30309,30783])):
            a,b = annual_example(baseline)
            self.assertEqual([b.rows["loaded"][k].costs[0]-e.costs[0]
                              for k,e in a.rows["loaded"].items()],values)
            report = self.checked(a,b,mode="complete")
            self.assertEqual(report["bounds"]["elapsed_ms"]["maximum"],str(max(values)))
            self.assertEqual(report["verdict"],"dominates" if baseline=="A" else "regression")

    def test_strict_in_each_dimension_vs_same_task(self):
        def build(x,y):
            return Machine("a",("reads","writes"),
                           {"a":{"A":("a","ok",x),"B":("a","ok",y)}},
                           checkpoints={"a":"done"})
        a,b = build([1,1],[1,1]),build([0,1],[1,0])
        each = self.checked(a,b)
        self.assertEqual(each["verdict"],"dominates")
        separate = strict_together(a,b,each)
        self.assertEqual(separate,dict(exists=False,closed=[[0],[1,2]]))
        self.assertTrue(verify_together(a,b,each,separate))
        separate["closed"][1].remove(2)
        with self.assertRaisesRegex(ValueError,"not closed"):
            verify_together(a,b,each,separate)
        cumulative = self.checked(a,b,mode="complete")
        together = strict_together(a,b,cumulative,mode="complete")
        self.assertTrue(together["exists"])
        self.assertEqual(together["task"]["head"],["A","B"])
        self.assertTrue(verify_together(a,b,cumulative,together,mode="complete"))
        with self.assertRaises(ValueError):
            verify_together(a,b,each,together)
        both = build([0,0],[0,0])
        proof = self.checked(a,both)
        shared = strict_together(a,both,proof)
        self.assertTrue(shared["exists"])
        self.assertTrue(verify_together(a,both,proof,shared))
        with self.assertRaises(ValueError):
            strict_together(b,a,self.checked(b,a))

    def test_invalid_inputs(self):
        for v in (True,0.2,-1,"-1/3","1/0"):
            with self.assertRaises(ValueError):
                Machine("s",["cost"],{"s":{"step":("s",(),[v])}})
        with self.assertRaises(ValueError):
            Machine("s",["cost"],{"s":{}})
        with self.assertRaises(ValueError):
            compare(*arithmetic_example(),checkpoints=["missing"])
        with self.assertRaises(ValueError):
            compare(arithmetic_example()[0],arithmetic_example(include_products=True)[1])


if __name__=="__main__":
    unittest.main()
