"""Separate discrete-time simulator and exhaustive checks of schedule certificates."""
from collections import defaultdict
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json
from random import Random
import unittest

from verification.critical_schedule import (RACE, ROOT, Task, compare, example, observer_bounds,
                                            profile, report, reversal, safe_ranges, schedule, verify)


def simulate(tasks,queues=None):
    """Tick by tick. Enqueue all releases at a tick before starting any task."""
    ready,start,finish = {},{},{}
    busy = {}
    order = defaultdict(list)
    for tick in range(max(t.release for t in tasks.values())+sum(t.duration for t in tasks.values())+1):
        for name,(k,end) in list(busy.items()):
            if end==tick:
                finish[k] = tick
                del busy[name]
        if len(finish)==len(tasks):
            return dict(ready=ready,start=start,finish=finish,queues=dict(order),makespan=tick)
        for k,t in tasks.items():
            if t.release<=tick and all(p in finish for p in t.after):
                ready.setdefault(k,tick)
        for r in {t.resource for t in tasks.values()}-busy.keys():
            waiting = [k for k in ready if k not in start and tasks[k].resource==r]
            if not waiting:
                continue
            if queues is not None:
                chosen = queues[r][len(order[r])]
                if chosen not in waiting:
                    continue
            else:
                chosen = min(waiting,key=lambda k:(ready[k],k))
            order[r].append(chosen)
            start[chosen] = tick
            busy[r] = chosen,tick+tasks[chosen].duration
    raise ValueError("stalled reference schedule")


def expand(spans):
    return {x for a,b in spans for x in range(a,b)}


class CriticalSchedule(unittest.TestCase):
    def test_fifo_anomaly_and_fixed_order(self):
        tasks = example(11,10)
        dynamic = compare(tasks,{"motion":9},race=RACE)
        self.assertEqual(dynamic["original"]["makespan"],40)
        self.assertEqual(dynamic["trial"]["makespan"],49)
        self.assertEqual(dynamic["original"]["winner"],"commit-peer")
        self.assertEqual(dynamic["trial"]["winner"],"commit-motion")
        self.assertFalse(dynamic["same_queues"])
        self.assertFalse(dynamic["same_visible"])
        self.assertIsNone(dynamic["all_critical_paths_shortened"])
        fixed = compare(tasks,{"motion":9},queues=dynamic["original"]["queues"],race=RACE)
        self.assertTrue(fixed["same_winner"])
        self.assertTrue(fixed["same_visible"])
        self.assertEqual(fixed["change"],0)
        self.assertFalse(fixed["all_critical_paths_shortened"])
        self.assertEqual(fixed["original"]["critical"],["peer","commit-peer","tail"])

    def test_first_winner_despite_fixed_queues(self):
        tasks = {"a":Task("left",11,output="alpha"),"b":Task("right",10,output="beta")}
        result = compare(tasks,{"a":9},race=("a","b"))
        self.assertTrue(result["same_queues"])
        self.assertTrue(result["all_critical_paths_shortened"])
        self.assertEqual(result["change"],-1)
        self.assertFalse(result["same_winner"])
        tie = schedule(dict(tasks,a=replace(tasks["a"],duration=10)),race=("a","b"))
        self.assertEqual(tie["batches"],[["a","b"]])
        self.assertEqual(tie["winner"],"a")

    def test_parallel_critical_paths_and_release(self):
        tasks = {"a":Task("q",4),"b":Task("r",4),"c":Task("q",2,("a","b"),release=4)}
        for shorter,strict in (({"a":1},False),({"a":1,"b":1},False),({"c":1},True)):
            result = compare(tasks,shorter)
            self.assertEqual(result["all_critical_paths_shortened"],strict)
        tasks["c"] = replace(tasks["c"],release=0)
        self.assertTrue(compare(tasks,{"a":1,"b":1})["all_critical_paths_shortened"])

    def test_independent_discrete_schedules(self):
        rng = Random(27144646)
        for _ in range(100):
            order = rng.sample(list("abcdef"),rng.randrange(2,7))
            tasks = {}
            for name in order:
                preds = tuple(k for k in tasks if not rng.randrange(4))
                tasks[name] = Task(rng.choice("ABC"),rng.randrange(1,8),preds,rng.randrange(5),
                                   name if rng.randrange(2) else None)
            variable = rng.choice(order)
            race = order[:2]
            initial = simulate(tasks)["queues"]
            for queues in (None,initial):
                proof = profile(tasks,variable,1,10,queues=queues)
                self.assertTrue(verify(tasks,variable,1,10,proof,queues=queues))
                ranges = safe_ranges(tasks,variable,1,10,proof,queues=queues,race=race)
                base = schedule(tasks,queues=queues,race=race)
                expected = {k:set() for k in ranges}
                for x in range(1,11):
                    trial = dict(tasks)
                    trial[variable] = replace(tasks[variable],duration=x)
                    truth = simulate(trial,queues)
                    actual = schedule(trial,queues=queues,race=race)
                    self.assertEqual(truth,{k:actual[k] for k in truth})
                    cell, = [c for c in proof["cells"] if c["span"][0]<=x<c["span"][1]]
                    self.assertEqual(cell["queues"],truth["queues"])
                    self.assertEqual(cell["batches"],actual["batches"])
                    for k,form in cell["finish"].items():
                        calculated = max(z+i*x for i,z in enumerate(form) if z is not None)
                        self.assertEqual(calculated,truth["finish"][k])
                    for key in ("queues","visible","winner"):
                        if actual[key]==base[key]:
                            expected["same_"+key].add(x)
                    if actual["makespan"]<=base["makespan"]:
                        expected["no_later"].add(x)
                        if x in expected["same_visible"] & expected["same_winner"]:
                            expected["safe"].add(x)
                            if actual["makespan"]<base["makespan"]:
                                expected["strict"].add(x)
                self.assertEqual({k:expand(v) for k,v in ranges.items()},expected)

    def test_huge_domain_and_interval_damage(self):
        r = 1<<100
        tasks = example(r+1,r)
        proof = profile(tasks,"motion",1,10*r)
        ranges = safe_ranges(tasks,"motion",1,10*r,proof,race=RACE)
        self.assertEqual(ranges["safe"],[[r+1,3*r+1]])
        # Exact ties at r, 2r, 3r and 4r separate the five open bands.
        starts = [1, r, r+1, 2*r, 2*r+1, 3*r, 3*r+1, 4*r, 4*r+1, 10*r+1]
        self.assertEqual([c["span"] for c in proof["cells"]],
                         [list(pair) for pair in zip(starts,starts[1:])])
        for key in ("queues","batches","time","span"):
            damaged = deepcopy(proof)
            cell = damaged["cells"][0]
            if key=="queues":
                cell["queues"]["queue"].reverse()
            elif key=="batches":
                cell["batches"].reverse()
            elif key=="time":
                cell["makespan"][1] += 1
            else:
                cell["span"][1] -= 1
            with self.assertRaises(ValueError):
                verify(tasks,"motion",1,10*r,damaged)

    def test_all_small_strict_reversals(self):
        windows = [(a,b) for a in range(1,7) for b in range(a,7)]
        for old,new in product(windows,repeat=2):
            for j in range(min(2,min(old[0],new[0]))):
                expected = set()
                for r in range(1,8):
                    if not new[1]+j<r<old[0]-j:
                        continue
                    late = min(simulate(example(n,r))["makespan"] for n in range(new[0]-j,new[1]+j+1))
                    early = max(simulate(example(n,r))["makespan"] for n in range(old[0]-j,old[1]+j+1))
                    if late>early:
                        expected.add(r)
                got = reversal(old,new,j)
                self.assertEqual(set(range(*got)) if got else set(),expected)

    def test_observer_extrema_are_tight(self):
        for n in (2,3,4):
            samples = defaultdict(set)
            for old,new in product(product(range(3),repeat=n),repeat=2):
                diff = [v-u for u,v in zip(old,new,strict=True)]
                samples[min(old),max(old),min(new),max(new)].add((min(diff),max(diff),sum(diff)))
            for (a,b,c,d),values in samples.items():
                bounds = observer_bounds(dict(count=n,min_ns=a,max_ns=b),dict(count=n,min_ns=c,max_ns=d))
                for key,column in zip(("min_delta","max_delta","total_delta"),zip(*values),strict=True):
                    self.assertEqual(bounds[key],[min(column),max(column)])

    def test_invalid_graph_or_queues(self):
        for tasks in ({},{"a":Task("q",0)},{"a":Task("q",True)},
                      {"a":Task("q",1,("missing",))},
                      {"a":Task("q",1,("b",)),"b":Task("r",1,("a",))}):
            with self.assertRaises(ValueError):
                schedule(tasks)
        tasks = {"a":Task("q",1),"b":Task("q",2,("a",))}
        for order in (["b","a"],["a"],["a","a"]):
            with self.assertRaises(ValueError):
                schedule(tasks,queues={"q":order})

    def test_record_and_synthetic_bounds(self):
        item = report()
        self.assertEqual(json.loads((ROOT/"evidence/critical-schedule.json").read_bytes()),item)
        model = item["synthetic"]
        self.assertEqual(model["thresholds"],[3074279,3139490])
        self.assertEqual(model["max_jitter"],32605)
        self.assertEqual(model["robust"],[3106884,3106885])
        actual = item["observed"]
        self.assertEqual(actual["groups"]["O"]["faster_pairs"],168)
        self.assertEqual(actual["groups"]["R"]["faster_pairs"],160)
        self.assertEqual(len(actual["groups"]["R"]["strict_separators"]),14)
        self.assertEqual(len(actual["requests"]["S"]["earlier"]),50)
        self.assertEqual(actual["monthly_waits"]["2274.03.07"]["min_delta"][1],-44118)


if __name__=="__main__":
    unittest.main()
