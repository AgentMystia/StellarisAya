"""Replay the retiming calculations independently of the lab's private recordings."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import motion_clock as report


class CombinedClock(TestCase):
    @classmethod
    def setUpClass(cls):
        old,cls.history,near=report.trade.inputs()
        cls.source={"A":"A","C":"B","M":"E"}
        # Use the historical B and E windows only as data for the algorithm,
        # never as evidence for the identity of a new product or process.
        cls.times={k:old["times"][v] for k,v in cls.source.items()}
        cls.table=near["local"]

    def test_previous_thresholds(self):
        labels=report.labels(dict(times=self.times,table=self.table),self.history)
        self.assertEqual(sum(map(len,labels["second"])),1050)
        old=json.loads((report.HERE/"paired-trade.json").read_bytes())["results"]
        result=report.project(self.times,labels)
        for key,entry in result.items():
            for domain,cases in entry.items():
                for field,rec in cases.items():
                    previous=old[self.source[key]][domain][field]
                    for name in ("equal","different"):
                        self.assertEqual(report.digest(rec[name]),report.digest(previous[name]))
                    self.assertEqual(rec["original"]["possible_first"],sorted(map(int,previous["first"])))

    def test_invalid_measurements(self):
        for index in range(3):
            table=deepcopy(self.table)
            table[26][10][index]^=1
            with self.assertRaises(ValueError):
                report.labels(dict(times=self.times,table=table),self.history)
        history=deepcopy(self.history)
        history["fields"]["N"][26][4]=100
        with self.assertRaisesRegex(ValueError,"trial observations|record identity"):
            report.prior.report(report.inputs()[0],history)
        for point in (0,1):
            times=deepcopy(self.times)
            times["C"]["windows"][0][point]=-1
            with self.assertRaises(ValueError):
                report.window(times["A"],times["C"],dict(ticks=report.TICKS,equal=True,first={}),True)

    def test_cover_expands(self):
        off=30*report.SECOND
        later=deepcopy(self.times)
        later["M"]["windows"]=[[a+off,b+off] for a,b in later["A"]["windows"]]
        result=report.cover(later)
        for q,support in zip(later["A"]["seconds"],result,strict=True):
            self.assertTrue(set(range(q-10,q+11))<=set(support))
            self.assertIn(q+60,support)
        with self.assertRaisesRegex(ValueError,"retiming support"):
            report.labels(dict(times=later,table=self.table),self.history)

    def test_product_and_control(self):
        record=json.loads((report.HERE/"v28m-clock.json").read_bytes())
        output=report.audit(record)
        self.assertEqual(report.digest(output),report.digest(
            json.loads((report.HERE/"v28m-clock-response.json").read_bytes())))
        self.assertEqual(output["support"],1050)
        rows=output["observations"]
        for k,n,rem,accept,end in (("N",50,12,1,670338590),("O",53,799,0,670358565)):
            r=rows[k]
            self.assertEqual((r["length"],r["accepted"],r["marker"],r["counter"]),
                             (n,accept,[rem,accept],end))
        self.assertNotEqual(rows["N"]["history"],rows["O"]["history"])
        self.assertEqual(output["clocks"]["CM"]["conditional"]["domain"],0)
        for k,deadline in (("AC",14),("AM",45),("CM",16)):
            result=output["clocks"][k]["phases"]
            self.assertEqual((result["must_diverge"],result["first_deadline"]),(10**9,deadline))
        for k,condition,measured,indices in (("M",1934777,24817117,[26]),
                                             ("C",971385479,994267819,[25,26])):
            for domain,threshold in (("conditional",condition),("measured",measured)):
                r=output["results"][k][domain]["decision"]
                self.assertEqual(r["original"]["guaranteed_first"],[26])
                self.assertEqual(r["original"]["possible_first"],[26])
                self.assertEqual((r["different"]["ns"],r["equal"]["ns"]),(0,threshold))
                self.assertEqual(r["equal"]["mandatory"],indices)
                self.assertIsNotNone(r["equal"]["prior"])

    def test_mislabeled_response(self):
        source=json.loads((report.HERE/"v28m-clock.json").read_bytes())
        data=deepcopy(source)
        data["predicates"]["N"]["product"]["accepted"]=0
        with self.assertRaisesRegex(ValueError,"response mismatch"):
            report.compare(data,self.history)
        data=deepcopy(source)
        data["matches"]["CM"]["conditional"]["domain"]=1
        with self.assertRaisesRegex(ValueError,"phase result"):
            report.replays(data,report.inputs()[0])

    def test_measured_origins_without_retiming_solver(self):
        # These intervals are disjoint and ordered. At a single index the
        # sum of the two integer intervals fills every intermediate value.
        data=json.loads((report.HERE/"v28m-clock.json").read_bytes())
        a=data["times"]["A"]
        lo,hi=a["start"]
        self.assertEqual(hi-lo+1,1554)
        for k in ("C","M"):
            times=data["times"][k]["windows"]
            self.assertTrue(all(y<u for (_,y),(u,_) in zip(times,times[1:])))
            certain=set()
            optional=set()
            decision=set()
            for j,((x,y),sec,options,info) in enumerate(zip(
                    times,a["seconds"],data["table"],self.history["fields"]["N"],strict=True),1):
                secs=set(range((lo+x)//10**9,1+(hi+y)//10**9))
                counts={s:n for s,n,w in options}
                rem={s:w%info[3] for s,n,w in options}
                self.assertEqual(rem[sec],info[6])
                for s in secs:
                    self.assertEqual(sec==s,counts[sec]==counts[s])
                    self.assertEqual(sec==s,rem[sec]==rem[s])
                    self.assertEqual((rem[s]<info[4])!=bool(info[7]),j==27)
                    if rem[s]<info[4] or info[7]:
                        decision.add(j)
                if j==27:
                    self.assertEqual((sec,rem[sec]),(51,12))
                    self.assertEqual({rem[s] for s in secs},{2681,1149} if k=="C" else {2681})
                if sec not in secs:
                    certain.add(j)
                elif len(secs)>1:
                    optional.add(j)
            self.assertEqual(decision,{27})
            self.assertEqual((len(certain),min(certain),optional),
                             (36,12,{4,18}) if k=="C" else (10,14,set()))
