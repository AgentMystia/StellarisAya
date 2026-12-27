"""Integer interval certificates and independent terminal-state controls."""
from math import isqrt
from pathlib import Path
from random import Random
import subprocess
import tempfile
import unittest

if __package__:
    from .root_seed import LIMIT, MAX_T, WORD, Result, certify, finish, seed, solve
else:
    from root_seed import LIMIT, MAX_T, WORD, Result, certify, finish, seed, solve


def reference(n):
    r = isqrt(n)
    s = r+n//r
    return Result(r,s,s//2)


class RootSeed(unittest.TestCase):
    def test_normalized_real_intervals(self):
        proof = certify()
        self.assertEqual(proof["normalized_intervals"],1<<18)
        self.assertEqual(proof["relative_denominator"],57000)
        self.assertLess(proof["max_product"],1<<63)

    def test_cpp20_all_integer_intervals_including_rounding(self):
        source = Path(__file__).with_name("root_seed_check.cpp")
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory)/"root_seed_check"
            subprocess.run(["c++","-std=c++20","-O2","-Wall","-Wextra","-Werror",
                            "-pedantic-errors",str(source),"-o",str(exe)],check=True)
            output = subprocess.check_output([str(exe)],text=True)
        intervals,count = map(int,output.split())
        self.assertEqual(intervals,6160376)
        self.assertEqual(count,LIMIT-8)

    def test_small_inputs_and_random_full_range(self):
        rng = Random(27144646)
        for n in range(8,65537):
            self.assertEqual(solve(n),reference(n),n)
        for _ in range(20000):
            n = rng.randrange(8,LIMIT)
            self.assertEqual(solve(n),reference(n),n)

    def test_terminal_discontinuities_and_power_boundaries(self):
        rng = Random(317)
        roots = [2,3,4,257,(1<<31)-1,1<<31,MAX_T-1,MAX_T]
        roots.extend(rng.randrange(3,MAX_T) for _ in range(5000))
        for r in roots:
            for k in (-1,0,r-1,r,2*r-1,2*r):
                n = r*r+k
                if 8<=n<LIMIT:
                    self.assertEqual(solve(n),reference(n),n)
        for e in range(3,64):
            for delta in range(-3,4):
                n = (1<<e)+delta
                if 8<=n<LIMIT:
                    self.assertEqual(solve(n),reference(n),n)

    def test_finish_inclusive_lower_and_square_neighbors(self):
        for t in (4,5,257,(1<<31),MAX_T-1,MAX_T):
            for d in (-t,-t+1,-2,-1,0,t-1,t,2*t-1):
                n = t*t+d
                if 8<=n<LIMIT:
                    self.assertEqual(finish(n,t),reference(n),(t,d))
        # Relaxing either side of the required interval by one is unsafe.
        self.assertNotEqual(finish(11,4),reference(11))
        self.assertNotEqual(finish(24,4),reference(24))

    def test_unsigned_top_and_single_division_width(self):
        y = seed(LIMIT)
        self.assertEqual(y,3037053022)
        self.assertLess(LIMIT>>32,y)
        self.assertLess(y,WORD)
        self.assertLess(LIMIT//y,WORD)
        self.assertGreater(y+LIMIT//y,WORD)
        t = (y+LIMIT//y)//2
        self.assertEqual(t,MAX_T)
        self.assertGreater(t*t,LIMIT-1)
        self.assertEqual(solve(LIMIT-1),Result(MAX_T-1,6074000999,MAX_T-1))

    def test_damaged_seed_and_wrong_dividend(self):
        with self.assertRaises(ArithmeticError):
            certify(odd_factor=46342)
        self.assertEqual(solve(LIMIT-1,odd_factor=46342).r,MAX_T+1)
        n = 257**2-1
        y = seed(n+1)
        wrong = finish(n,(y+n//y)//2)
        self.assertEqual(wrong.r,reference(n).r)
        self.assertEqual(wrong,Result(256,513,256))
        self.assertEqual(solve(n),Result(256,514,257))
        for bad in (0,7,LIMIT,8.0,False):
            with self.assertRaises(ValueError):
                solve(bad)


if __name__=="__main__":
    unittest.main()
