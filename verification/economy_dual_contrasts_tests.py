"""Offline controls only. The archived timing programs are never launched."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import economy_dual_contrasts as c


class OfflineContrasts(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trials=c.archive()

    def test_work_and_outputs(self):
        fixed=1024*33
        self.assertEqual(c.expected("resource/miss/337"),((2048,2048*0x25f,0),2048*337))
        self.assertEqual(c.expected("resource/first/337"),((fixed,0x10300*fixed,fixed),fixed))
        self.assertEqual(c.expected("category/last/1/min"),((fixed,fixed*0x25f,0),fixed))
        self.assertEqual(c.expected("category/last/1/zero"),c.expected("category/last/1/negative"))
        self.assertEqual(c.expected("resource/mixed/108/one"),c.expected("resource/mixed/108/over"))
        self.assertNotEqual(c.expected("resource/mixed/108/min"),c.expected("resource/mixed/108/one"))
        self.assertEqual(len(self.trials["ML"].ns),896)
        self.assertEqual(self.trials["ZP"].identity,self.trials["ML"].identity)

    def test_changed_count_and_predecessor_fail(self):
        path=c.ROOT/"benchmarks/economy-dual-map.json"
        plan=json.loads(path.read_bytes())["plan"]
        changed=deepcopy(plan)
        changed["amounts"]["answers"][1][2]+=1
        with self.assertRaisesRegex(ValueError,"callbacks"):
            c.plan_identity(changed,"ML")
        changed=deepcopy(plan)
        changed["order"][0],changed["order"][1]=changed["order"][1],changed["order"][0]
        with self.assertRaisesRegex(ValueError,"predecessor"):
            c.plan_identity(changed,"ML")
        with self.assertRaisesRegex(ValueError,"different sample"):
            c.live_lengths(dict(image=c.V21B,raw="",positions=""),b"",b"")

    def test_paired_units_and_spread(self):
        for trial in self.trials.values():
            task="resource/first/337"
            for k in trial.roles:
                self.assertEqual(len(trial.delta(task,k)),8)
                for i,x in enumerate(trial.delta(task,k)):
                    raw=trial.ns[task]
                    self.assertAlmostEqual(x,(raw[k][i]-raw["O"][i])/(1024*33),places=10)
        self.assertEqual([c.delay(i) for i in (2,3,4,5)], [1,2,0,1])
        self.assertEqual(max(c.delay(n) for n in range(1,65)),2)
        self.assertEqual(c.summarize([list(range(-4,4)),[0]*8])["positive"],3)
        self.assertEqual(self.trials["ZP"].details["same_fragment"],["category"])
        self.assertEqual(self.trials["FT"].details["same_fragment"],["category"])
        self.assertEqual(self.trials["ML"].details["same_fragment"],[])
        self.assertEqual(c.scatter(self.trials["ML"],"resource/first/337","M")["blocked"],[])
        self.assertNotEqual(c.scatter(self.trials["ML"],"resource/miss/337","M")["blocked"],[])

    def test_same_length_contract(self):
        for n in range(2,16):
            head=c.expected(f"category/first/{n}")
            tail=c.expected(f"category/last/{n}")
            self.assertEqual(head[0][::2],tail[0][::2])
            self.assertEqual(tail[1],head[1]*n)
        losses=c.shared_losses(self.trials)
        for family in c.TRIALS:
            for row in losses[family]:
                self.assertGreater(row["smaller"],0)
                for k in family:
                    self.assertTrue(all(x>0 for x in self.trials[family].delta(row["task"],k)))
        self.assertIn("category/miss/4",{row["task"] for row in losses["ZP"]})
        self.assertIn("resource/miss/4",{row["task"] for row in losses["FT"]})

    def test_profile_requires_main_thread_and_group(self):
        meta={"image":c.V21B,"sample_period_ns":503000,"phases":{}}
        rows=["# pid 1 lost 0 period_ns 503000"]
        inputs=[]
        for name,pc in (("econ_category","59101b0"),("econ_resource","5910220")):
            meta["phases"][name]={"group":len(c.HOT)}
            for n in c.HOT:
                rows.append(f"0\t1\tmain\t{pc}")
                inputs.append(f"{name} group {pc} {n} 0")
        def verify():
            a,b=["\n".join(seq).encode() for seq in (rows,inputs)]
            return c.live_lengths(meta|dict(raw=c.digest(a),positions=c.digest(b)),a,b)
        self.assertEqual(verify()["groups"]["econ_resource"]["337"],1)
        rows[-1]="0\t2\tmain\t5910220"
        with self.assertRaisesRegex(ValueError,"duplicated or missing"):
            verify()

    def test_resource_specific_differences(self):
        for shape in c.SHAPES:
            result=c.paired(self.trials["ML"],"resource",shape,(32,33,63,64,65,108))
            self.assertEqual(result["positive_pairs"],48)
        for trial,ordinal in (("ML",3),("FT",4)):
            values=c.occupancy(self.trials[trial],"resource","O")
            for shape in ("miss","last","mixed"):
                self.assertEqual(values[shape]["max_counts"][ordinal-1],20)
            self.assertLess(values["first"]["max_counts"][ordinal-1],3)
