import json
from pathlib import Path
import unittest

from patcher import ORIGINAL,V23S,V24E
from . import trade_arithmetic as model


class TradeArithmetic(unittest.TestCase):
    def test_linked_evidence(self):
        folder=Path(__file__).resolve().parents[1]/"evidence"
        observed=json.loads((folder/"trade-arithmetic.json").read_bytes())
        self.assertEqual(observed["proof"],model.proof())
        possible={key for key,v in observed["proof"].items() if v["status"]=="sat"}
        self.assertEqual(possible,{"zero_score","equal_threshold"})
        for key,identity in (("A",ORIGINAL),("E",V24E),("S",V23S)):
            row=observed["rows"][key]
            self.assertEqual(row,observed["rows"]["A"]|dict(identity=identity))
            self.assertEqual((row["functions"],row["positions"]),(20,397))
            result=row["exits"]
            self.assertEqual((result["inputs"],result["faults"],result["accepted"]),(1584,144,813))

    def test_dividend_and_continuation(self):
        for stream in (0,1,model.MASK):
            for score in (-(1<<63),0,1,1<<32):
                for divisor in (-(1<<31),-10000,-1,0,1,17,10000,(1<<31)-1):
                    row=model.signed_effect(model.MASK,stream,score,divisor)
                    self.assertEqual((row["after"],row["stream"]),(0,stream))
                    self.assertEqual(row["threshold"],20 if score>0 else 100)
                    self.assertTrue(0<=row["draw"]<1<<31)
                    self.assertEqual(row["fault"],divisor==0)
                    if divisor:
                        self.assertEqual(row["quotient"]*divisor+row["remainder"],row["draw"])
                        self.assertTrue(0<=row["remainder"]<abs(divisor))
                        self.assertEqual(row["passed"],row["remainder"]<row["threshold"])
                    else:
                        self.assertFalse({"quotient","remainder","passed"}&set(row))
        for state,stream,score,divisor in ((1<<32,0,0,1),(0,1<<32,0,1),(0,0,1<<63,1),(0,0,0,1<<31)):
            with self.assertRaises(ValueError):
                model.signed_effect(state,stream,score,divisor)
