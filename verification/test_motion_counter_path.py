"""Counterexamples to treating two years as independent complete histories."""
from copy import deepcopy
from unittest import TestCase

from .annual_counter_path import Read
from .motion_counter_path import anchored,check_public,connected,controllers,locate
from .motion_counter_records import digest,field,log_segments


def state(day,count):
    return dict(day=day,tick=0,seed=7,count=count,ai={"4":dict(count=count,seed=99)})


def sample(peak):
    return dict(states=[state(0,0),state(1,peak),state(2,20)],
                traces=[[Read(0,3,3,True)],[Read(1,7,12,True)]],automatic={})


class Chains(TestCase):
    def test_same_calendar_distinct_pauses(self):
        a,b=sample(10),sample(5)
        x=connected({"A":a,"M":b})
        self.assertEqual(x["joint"]["drop"],0)
        self.assertEqual(x["limits"],dict(lower=0,cross=5,upper=5))
        self.assertEqual(x["joint"]["rows"],10)
        self.assertEqual(sum(t["rows"] for t in x["years"]),12)
        self.assertNotEqual(a["states"][1],b["states"][1])
        self.assertEqual(controllers(a["states"][1],b["states"][1])["fields"],{"count":1})

    def test_cannot_omit_a_pause(self):
        a,b=sample(102),sample(7)
        x=connected({"A":a,"M":b})
        self.assertEqual(x["joint"]["drop"],90)
        check_public(x["joint"])
        broken=deepcopy(x["joint"])
        broken["drop"]+=1
        with self.assertRaises(ValueError):
            check_public(broken)
        self.assertEqual(anchored(a["traces"],a["states"])[2],Read(1,0,102,True))
        self.assertEqual(x["original_events"],[["A","pause",1,None],["A","sample",2,0]])
        self.assertEqual(locate(a,4)[:3],("pause",2,None))
        with self.assertRaisesRegex(ValueError,"joined index"):
            locate(a,5)

    def test_retained_autosave_is_an_extra_constraint(self):
        a,b=sample(10),sample(10)
        for run in (a,b):
            run["states"][1]=state(2,10)
            run["states"][2]=state(3,20)
            run["traces"][1]=[Read(2,7,12,True)]
        a["automatic"][0]=[Read(1,4,1,True)]
        x=connected({"A":a,"M":b})
        self.assertEqual(x["joint"]["drop"],2)
        self.assertEqual(x["joint"]["lower"]["reason"],"clock")
        self.assertEqual(x["checkpoint_only_drop"],0)
        self.assertEqual(x["checkpoint_only_joint"]["drop"],0)
        a["automatic"][0]=[Read(3,4,1,True)]
        with self.assertRaisesRegex(ValueError,"misplaced"):
            connected({"A":a,"M":b})

    def test_reject_wrong_join(self):
        a,b=sample(8),sample(8)
        b["states"][0]["seed"]+=1
        with self.assertRaisesRegex(ValueError,"incompatible"):
            connected({"A":a,"M":b})
        with self.assertRaisesRegex(ValueError,"missing"):
            anchored(a["traces"],a["states"][:-1])
        with self.assertRaisesRegex(ValueError,"outside"):
            anchored([[Read(2,0,4)],a["traces"][1]],a["states"])

    def test_boundary_and_event_order(self):
        event="[effect_impl.cpp]: sample"
        choice="[eventcommands.cpp]: select"
        finish="Performance run took 1.75s"
        states=[state(i,3*i) for i in range(3)]
        keys=["0 1 Return","1 0 Return"]
        def run(lines):
            normalized=[line.replace("1.75s","<duration>") for line in lines]
            receipt=dict(seconds=[1.75,1.75],game_log=digest(normalized),
                         decisions_sha256=digest(["select"]),effects_sha256=digest(["sample"]),
                         inputs=digest(keys),input_count=2)
            return log_segments(lines,keys,states,receipt)
        a=run([event,choice,finish,finish])
        b=run([choice,event,finish,finish])
        c=run([event,finish,choice,finish])
        self.assertEqual([x["count"] for x in a["inputs_between_pauses"]],[1,0])
        self.assertEqual([x["count"] for x in a["inputs_on_pauses"]],[0,1,0])
        self.assertNotEqual(a["between_completions"],b["between_completions"])
        self.assertNotEqual(a["between_completions"],c["between_completions"])
        with self.assertRaisesRegex(ValueError,"completion"):
            run([event,choice,finish])

    def test_only_top_level_count(self):
        blob=b'\nrandom_count=12\ncountry={\n\trandom_count=5\n}\n'
        self.assertEqual(field(blob,b"random_count"),b"12")
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            field(blob+b"random_count=12\n",b"random_count")
