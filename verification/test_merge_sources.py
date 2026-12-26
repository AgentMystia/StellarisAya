"""Conservative call arguments, private pointers and row admission."""
from pathlib import Path
import sys
import unittest

if __package__:
    from . import merge_sources as ms
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import merge_sources as ms


def advance(state,hexbytes):
    for ins in ms.dis.disasm(bytes.fromhex(hexbytes),0):
        state = ms.transfer(ins,state)
    return state


class SourceFacts(unittest.TestCase):
    def test_masks(self):
        self.assertEqual(ms.denied(None,None),())
        self.assertEqual(ms.denied(0x400AC2FE,0), (597,598,599))
        self.assertEqual(ms.denied(0x100,0), (597,))
        self.assertEqual(ms.denied(0x10000,0), (598,599))
        self.assertEqual(ms.denied(0x50100,0x40000), (597,))
        self.assertEqual(ms.denied(0x50100,0x100), (598,599))

    def test_all_predecessors(self):
        a,b = ({"rsi":("slot",frozenset({q}))} for q in (0x78,0x88))
        merged = ms.join(a,b)
        result = advance(merged,"4883c678")
        self.assertEqual(result["rsi"],("source",frozenset({0x78,0x88})))
        self.assertNotIn("rsi",ms.join(a,result))
        self.assertNotIn("rsi",ms.join(a,{}))
        self.assertEqual(advance(a,"89f6"),{})
        self.assertEqual(advance(a,"40b601"),{})

    def test_shifted_spill(self):
        state = {"rsp":("stack",-32),"rax":("registry",0)}
        state = advance(state,"4889442408 e800000000 488b442408 488b7078 4883c678")
        self.assertEqual(state["rsi"],("source",frozenset({0x78})))
        self.assertNotIn(-24,advance(state,"8944240c"))
        self.assertNotIn(-24,advance(state,"89040c"))
        self.assertEqual(advance(state,"89442410")[-24],("registry",0))

    def test_partial_mask_and_call(self):
        v = advance({},"41b800010000 4531c9")
        self.assertEqual(v,{"r8":("int",256),"r9":("int",0)})
        self.assertNotIn("r8",advance(v,"41b000"))
        self.assertEqual(advance(v,"e800000000"),{})

    def test_loop_and_unknown_edge(self):
        # Both successors reach RET, but only one passes through MOV R8B,1.
        code = bytes.fromhex("41b800010000 7403 41b001 c3")
        c = ms.code(code,0,len(code))
        edges,_ = ms.graph(code,c,[])
        self.assertNotIn("r8",ms.reaching(c,edges)[len(code)-1])
        code = bytes.fromhex("ffe0")
        with self.assertRaises(ValueError):
            ms.graph(code,ms.code(code,0,2),[])


if __name__=="__main__":
    unittest.main()
