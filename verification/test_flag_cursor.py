"""Check the scope of the four independent scalar stepping experiments."""
from pathlib import Path
import json
from unittest import TestCase

from patcher import ORIGINAL
from .flag_cursor import CODE, SHORT, MISS, HEAD, prove
from .register_machine import code_at


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"/"flag-cursor.json"


class RelativeImage:
    """Handle just one code slice without manufacturing a game binary."""
    def __init__(self,body):
        self.content=bytes.fromhex("66391c427411")+body

    def __getitem__(self,part):
        if not isinstance(part,slice) or part.start<HEAD or part.stop>MISS:
            raise ValueError("unexpected address")
        return self.content[part.start-HEAD:part.stop-HEAD]


class Increment(TestCase):
    def test_proof_replay(self):
        data=json.loads(EVIDENCE.read_bytes())
        self.assertEqual(data["stock"],ORIGINAL)
        self.assertEqual(set(data["variants"]),CODE.keys())
        for name,seq in CODE.items():
            stats=data["variants"][name]
            code=RelativeImage(seq)
            self.assertEqual(prove(code,name),stats["queries"])
            self.assertEqual(stats["same_pcs"],name!="I")
            self.assertEqual(stats["steps"],{hex(p):[i.mnemonic,i.op_str]
                             for p,i in code_at(code,(HEAD,MISS)).items()})
            expected="unsat" if name in ("D","O") else "sat"
            status={k:v["status"] for k,v in stats["queries"].items()}
            self.assertEqual(status,dict(reads_and_exits="unsat",intermediate_values="unsat",
                intermediate_flags_differ=expected,first_increment_differs=expected))
            index=int(stats["control"]["pc"],16)-SHORT
            swapped=RelativeImage(seq[:index]+bytes.fromhex("4839c8")+seq[index+3:])
            self.assertEqual(prove(swapped,name,bad=True),stats["control"]["symbolic"])
            self.assertEqual(stats["control"]["changed"],["eflags"])

    def test_intermediate(self):
        variants=json.loads(EVIDENCE.read_bytes())["variants"]
        stock=variants["O"]["witness"]
        self.assertEqual(stock,variants["D"]["witness"])
        self.assertEqual(len(stock),16)
        for i,row in enumerate(stock):
            self.assertEqual(row["before"]&1,int(row["less"]))
            x=row["x"]
            y=(x+1)%(1<<64)
            for key,stats in variants.items():
                obs=stats["witness"][i]
                self.assertEqual(obs|dict(intermediate=row["intermediate"]),row)
                yflags=row["original"]
                self.assertEqual(yflags,row["intermediate"])
                self.assertEqual(yflags&1,int(y==0))
                self.assertEqual(bool(yflags&16),x%16==15)
                self.assertEqual(bool(yflags&2048),x==(1<<63)-1)
                self.assertEqual(obs["after"],0x44)
                expect=dict(O=yflags,D=yflags,I=(yflags&~1)|(row["before"]&1),
                            L=row["before"],S=yflags^17)
                self.assertEqual(obs["intermediate"],expect[key])
        self.assertEqual([variants[key]["witness"][0]["intermediate"] for key in CODE],
                         [0,0,1,149,17])

    def test_fault_and_publication(self):
        rows=json.loads(EVIDENCE.read_bytes())["variants"]
        self.assertEqual(len({r["predicate"] for r in rows.values()}),len(CODE))
        self.assertEqual(len({r["native"]["runner"] for r in rows.values()}),len(CODE))
        self.assertEqual(len({r["native"]["output"] for r in rows.values()}),1)
        for r in rows.values():
            self.assertEqual(r["faults"],1232)
            self.assertEqual(r["complete"],dict(fault=246,returned=472))
            self.assertEqual(r["steps_tested"],dict(after=519,fault=592,last=584,normal=2853,
                                                     publish=519,remove=519))
