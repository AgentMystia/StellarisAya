"""Small executable witnesses for the normal return fixed point."""
from pathlib import Path
import sys
import unittest

if __package__:
    from . import forward_flow as fw
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import forward_flow as fw


def solve(code,v,*,symbols=None,tables=None):
    b = bytes.fromhex(code)
    s = fw.Summaries(lambda pc:fw.f.code_at(b,pc),symbols or {},tables or {})
    result = s.solve(0,v)
    return result,s.pending((0,frozenset(v))),s


class Forward(unittest.TestCase):
    def test_recursive_growth(self):
        # Either pass EAX through or recurse. The caller above both
        # branches must be awakened when the recursive summary grows.
        code = "e801000000 c3 85ff 7405 e8f7ffffff c3"
        out,open_,s = solve(code,fw.f.AL)
        self.assertEqual(out,fw.f.AL)
        self.assertFalse(open_)
        self.assertEqual(len(s.inputs),2)
        self.assertEqual(len(s.readers[6,frozenset(fw.f.AL)]),2)
        out,open_,_ = solve("e801000000 c3 85ff 7405 e8f7ffffff 31c0 c3",fw.f.AL)
        self.assertFalse(out|open_)

    def test_pop_transmits_selected_bytes(self):
        # push rax, clobber eax, overwrite byte 1 of the slot, pop rcx.
        out,open_,_ = solve("50 31c0 c644240100 59 c3",fw.f.RAX)
        self.assertFalse(open_)
        self.assertEqual(out,{"rcx.0","rcx.2","rcx.3"})
        out,open_,_ = solve("50 31c0 59 84ed c3",{"rax.1"})
        self.assertIn((4,"input"),open_)

    def test_nested_forwarding(self):
        # AL survives the callee, so TEST AL,AL in the parent is a use.
        code = "e803000000 84c0 c3 "
        self.assertEqual(solve(code+"c3",fw.f.AL)[1],{(5,"input")})
        self.assertFalse(solve(code+"31c0 c3",fw.f.AL)[1])
        self.assertEqual(solve(code+"ff5210 c3",fw.f.AL)[1],{(8,"dispatch")})
        self.assertEqual(solve(code+"ffe2",fw.f.AL)[1],{(8,"tail")})

    def test_switch_keeps_each_successor(self):
        code = "ffe2 31c0 c3 84c0 c3"
        self.assertEqual(solve(code,fw.f.AL,tables={0:(2,5)})[1],{(5,"input")})
        self.assertEqual(solve(code,fw.f.AL,tables={0:(2,2)})[1],set())

    def test_plt_signature_and_varargs(self):
        jmp = "ff2500000000"
        self.assertEqual(solve(jmp,fw.f.AL,symbols={6:"sprintf"})[1],{(0,"argument")})
        self.assertEqual(solve(jmp,{"rcx.1"},symbols={6:"vsnprintf"})[1],{(0,"argument")})
        self.assertEqual(solve(jmp,fw.f.AL,symbols={6:"unreviewed"})[1],{(0,"signature")})
        self.assertEqual(solve(jmp,fw.f.RAX,symbols={6:"strlen"})[:2],(set(),set()))
        out,why,_ = solve(jmp,fw.f.RAX,symbols={6:"pthread_mutex_lock"})
        self.assertEqual(out,{"rax.3"})
        self.assertFalse(why)

    def test_unknown_dispatch_is_not_a_clean_return(self):
        # A nested unresolved edge must survive in the outer report,
        # even if its return value is unused.
        _,why,_ = solve("e803000000 31c0 c3 ff5210 c3",{"rcx.2"})
        self.assertEqual(why,{(8,"dispatch")})

    def test_ordinary_call_still_transmits_r10(self):
        # The successor explicitly tests a high bit after a direct call
        # whose callee only writes the low return byte.
        _,why,_ = solve("e804000000 4585d2 c3 b001 c3",{"r10.2"})
        self.assertEqual(why,{(5,"input")})

    def test_early_exit_does_not_touch_following_block(self):
        code = "e804000000 4585d2 c3 ff2500000000"
        _,why,_ = solve(code,{"r10.2"},symbols={15:"_ZSt16__throw_bad_castv"})
        self.assertFalse(why)
        _,why,_ = solve(code,{"r10.2"},symbols={15:"strlen"})
        self.assertEqual(why,{(5,"input")})


if __name__=="__main__":
    unittest.main()
