"""Rt's exact 2..7 state, excluded high words and no-change obligations."""
import json
import unittest

from benchmarks import tiny_exit as test
from . import tiny_exit as proof
from .root_flow import LOOPS


class TinyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rt=json.loads(test.PROOF.read_bytes())
        cls.rd=json.loads(test.parent.PROOF.read_bytes())

    def test_registers_and_native_recovery(self):
        data=self.rt
        self.assertEqual((data["candidate"],data["parent"]),
                         (test.IMAGES["dispatch"],test.IMAGES["guarded"]))
        for key in ("cases","controls","damage","dispatch","faults","forced_native","vectors",
                    "history","references","boundaries","signed"):
            self.assertEqual(data[key],self.rd[key])
        self.assertEqual(data["proof"]["parent"],self.rd["proof"])
        self.assertEqual(data["layout"]["size"],1017)
        self.assertEqual(data["frames"]["signal_positions"],1002)
        self.assertEqual(data["projection"]["cfa"],128)
        self.assertEqual(data["projection"]["edges"]["0x1c2bb77"],"0x3829a5b")
        for site in LOOPS:
            old=self.rd["layout"]["roots"][site]
            item=data["layout"]["roots"][site]
            self.assertEqual(item["start"],old["start"])
            self.assertEqual(item["size"]-old["size"],30*int(site=="root_c"))
            for role,count in (("stock",4),("final",11 if site=="root_b" else 9)):
                queries=data["registers"][role][site]["checks"]
                self.assertEqual((len(queries),{v["status"] for v in queries.values()}),(count,{"unsat"}))
            self.assertEqual(data["registers"]["negative"][site]["status"],"sat")
        for key,now in data["traces"].items():
            self.assertEqual([b-a for a,b in zip(now,self.rd["traces"][key],strict=True)],
                             [0,2*int(2<=int(key)<8),0])

    def test_direct_states_and_all_class_boundaries(self):
        table=self.rt["entry"]
        self.assertEqual(len(table),82)
        for key,row in table.items():
            n=int(key)
            if 2<=n<8:
                r=1 if n<4 else 2
                s=r+n//r
                want=[r,s,s//2,0 if n==3 else 0x44]
                self.assertEqual(row["terminal"],want)
                self.assertEqual(self.rt["proof"]["terminal"][key],want)
                self.assertEqual((row["before"],row["after"]),(18,16))
            else:
                self.assertEqual(row["before"],row["after"])
                self.assertNotIn("terminal",row)
        for n in (0,1):
            self.assertEqual(table[str(n)]["after"],4)
        for k in (32,33,47,62,63):
            for low in range(9):
                n=(1<<k)+low
                self.assertEqual(table[str(n)]["input"],n)
                self.assertEqual(table[str(n)]["destination"],"0x1c2bb7d" if k==63 else "0x38297c0")
        self.assertEqual(self.rt["retry"]["classes"],self.rd["retry"]["classes"])
        for item in self.rt["retry"]["cases"].values():
            self.assertEqual(item["previous"],item["current"])

    def test_mutant_observations(self):
        m=self.rt["mutations"]
        self.assertEqual(len(m),11)
        self.assertEqual(m["lost zero"]["rsi"],4)
        self.assertEqual(m["lost one"]["rsi"],5)
        self.assertEqual(m["bypass two"]["wrong"],hex(proof.BYPASS))
        self.assertEqual(m["narrow positive"]["n"],(1<<32)+2)
        self.assertEqual(m["narrow positive"]["rsi"],6)
        self.assertEqual(m["narrow negative"]["n"],(1<<63)+7)
        self.assertEqual(m["narrow negative"]["rsi"],11)
        self.assertEqual(m["R10 constant"]["changed"],["r10"])
        self.assertEqual(m["source of z"]["changed"],["eflags","rdx"])
        self.assertEqual(m["reverse compare"]["changed"],["eflags"])

    def test_input_contract(self):
        old=test.parent.cells(json.loads(test.PREVIOUS.read_bytes()))
        self.assertEqual(set(test.warnings(old,"dispatch")),{test.FOCUS[0]})
        self.assertTrue(set(test.FOCUS)<set(test.old_warnings()))
        self.assertEqual(len(test.old_warnings()),18)
        for lead in test.LEADS:
            self.assertEqual(test.SPEC.cases(lead),test.parent.SPEC.cases(lead))
            seq,repeats=test.datasets(lead)["retrain"]
            self.assertEqual(repeats,2048)
            self.assertEqual([seq.count(n) for n in range(8)],[26]*8)

    def test_registered_outcomes(self):
        data=json.loads((test.HERE/"tiny_exit.json").read_bytes())
        rows=test.cells(data)
        alerts=test.warnings(rows,"dispatch")
        expected={(lead,"stock","b/retrain") for lead in test.LEADS}
        expected.update({("low","stock","b/injection2"),("low","v9","b/eleven"),
                         ("low","v9","b/twentysix")})
        self.assertEqual(set(alerts),expected)
        for lead in test.LEADS:
            self.assertEqual(alerts[lead,"stock","b/retrain"][0],12)
        for role,expected in (("stock",(174,1)),("v9",(81,2)),("guarded",(0,3))):
            entries=[r["direction"] for k in test.LEADS for r in
                     test.comparisons(rows,k,"dispatch",role).values()]
            self.assertEqual((entries.count("faster"),entries.count("slower")),expected)
        self.assertEqual(test.comparisons(rows,"negative","dispatch","stock")["b/retrain"]["direction"],
                         "slower")
        data["groups"]["low"]["images"]["guarded_abc"]["executable"]="other"
        with self.assertRaisesRegex(ValueError,"different executable"):
            test.fixed_controls(data)


if __name__=="__main__":
    unittest.main()
