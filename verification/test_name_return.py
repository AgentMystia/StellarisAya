"""Body equivalence, input identities and per-position screening for the two return loops."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import name_offset as offsets,name_return as trials
from . import name_return as v


class ReturnWord(TestCase):
    def test_links(self):
        report=json.loads(v.PROOF.read_bytes())
        self.assertEqual(report["sources"],v.sources())
        q=v.proof()
        self.assertEqual({k for k,x in q.items() if x=="sat"},{"wrong_width","changed_word","lost_branch"})
        self.assertEqual(len(q),8)
        first=json.loads(v.base.PROOF.read_bytes())["variants"]["C"]
        for key in "BE":
            row=report["variants"][key]
            self.assertEqual(row["instructions"]["queries"],q)
            self.assertEqual(len(set(row["instructions"]["negative"])),21)
            self.assertEqual(row["access"],first["access"])
            self.assertEqual(row["earlier"],first["earlier"])
            self.assertEqual(row["manifest"]["site"],first["manifest"]["site"])
            self.assertEqual(row["native"]["events"]["counts"],first["native"]["events"]["counts"])
            self.assertEqual(row["native"]["events"]["changed_words"],0)
            self.assertEqual(row["native"]["events"]["interventions"],32)
            self.assertEqual(row["native"]["events"]["converged"],2112)
            self.assertEqual(row["frames"]["info"]["entries"],147533)
            self.assertEqual(row["frames"]["native"]["signal_positions"],900 if key=="B" else 911)
            self.assertEqual((row["readelf"]["common"],row["readelf"]["extra"]),(147532,6))
            self.assertEqual(row["references"]["metadata"]["overlaps"],0)

    def test_position_work(self):
        data=json.loads(trials.FILE.read_bytes())
        self.assertEqual(len(data["runs"]),50)
        task=data["runs"][0]["tasks"]
        source=deepcopy(task[0][0])
        for i in range(6):
            with self.subTest(column=i):
                task[0][0][i]=0 if i==5 else source[i]+1
                with self.assertRaises(ValueError):
                    trials.unpack(task,0)
                task[0][0]=source.copy()
        self.assertEqual(len(trials.unpack(task,0)),19)
        data["runs"][1]["stdout"]="0"*64
        with self.assertRaisesRegex(ValueError,"transcript"):
            trials.collect(data)

    def test_offset_coverage(self):
        data=json.loads(offsets.FILE.read_bytes())
        matrix=offsets.sweep(data)
        self.assertEqual(set(matrix),{0,3,10})
        for x in matrix.values():
            for sample in x.values():
                self.assertEqual(list(map(len,sample)),[256]*4)
        with self.assertRaisesRegex(ValueError,"position"):
            data["rows"][1]["results"][400][1]+=16
            offsets.analyze(data)

    def test_position_regression_survives_group_gain(self):
        controls=dict(O=[[200]*256 for _ in range(10)],B=[[100]*256 for _ in range(10)])
        for row in controls["B"]:
            row[13]=201
        result=trials.compare(controls,"O","B")
        self.assertEqual(result["group"]["direction"],"faster")
        self.assertEqual(result["slow"],[208])
        self.assertEqual(result["warn"],[208])

    def test_earlier_offsets_cannot_predict_later_slow_positions(self):
        sweep=offsets.analyze(json.loads(offsets.FILE.read_bytes()))
        for modes in sweep.values():
            for result in modes.values():
                self.assertEqual((result["both"],result["held"],result["always_fast"]),([],[],[]))
        self.assertEqual(sweep["none"]["O"]["slow_counts"],[2,0,0,0])
        self.assertEqual(sweep["short_prefix"]["O"]["slow_counts"],[7,1,0,25])
        self.assertEqual(len(sweep["short_prefix"]["O"]["false_positives"]),1)

    def test_process_and_position_results(self):
        data=json.loads(trials.FILE.read_bytes())
        table,scores,chosen=trials.report(data)
        self.assertIsNone(chosen)
        self.assertEqual(len(table),19)
        for variant,alerts in (("B",4),("E",5)):
            score=scores[variant]
            self.assertFalse(score["eligible"])
            self.assertEqual((score["losses"],score["position_losses"]),([],[]))
            self.assertEqual(len(score["warnings"]),alerts)
            for ref in "OJ":
                self.assertEqual(table["none"][ref+variant]["group"]["direction"],"mixed")
                self.assertEqual(table["scattered"][ref+variant]["group"]["direction"],"faster")
        self.assertEqual(table["none"]["CB"]["group"]["direction"],"slower")
        self.assertEqual(len(table["none"]["CB"]["slow"]),50)
