"""Source-only checks of the v13 proof domains and negative controls."""
import unittest

from patcher import build
from . import blocks, serial_vectors, store_contract, visibility_contract


class Functions(unittest.TestCase):
    def test_exact_scan_set(self):
        self.assertEqual(set(build.PRECISE_SCANS), set(blocks.ARG) | set(build.SERIAL_SCANS))
        self.assertEqual(len(build.PRECISE_SCANS),36)

    def test_three_inductions_and_controls(self):
        for shape in ((2,1),(4,1),(4,4)):
            result = serial_vectors.bounds(*shape,precise=True)
            self.assertEqual([result[key] for key in ("read_prefix","first_exit","continue_block",
                                                     "exhaustion")],["unsat"]*4)
            self.assertEqual(result["without_first_branch"],"sat")
            self.assertEqual(result["without_first_bound"],"sat")

    def test_last_safe_getter_and_one_byte_error(self):
        self.assertEqual(visibility_contract.page_proof(),{"0xf46":"unsat","0xf47":"sat"})

    def test_store_guard_strength(self):
        self.assertEqual(store_contract.induction(),dict(append="unsat",merge="unsat",
            append_without_source="sat", merge_first_row_only="sat",tail_4="unsat",tail_16="unsat"))

    def test_all_partial_stores_are_observable(self):
        stores = [("key",200,b"abcd"),("count",300,b"efgh")]
        store_contract.committed([(200,b"abcd"),(300,b"efgh")],stores)
        for wrong in ([(300,b"efgh"),(200,b"abcd")],[(200,b"abcd")],[(200,b"abcd"),(300,b"ABCD")]):
            with self.assertRaises(ValueError):
                store_contract.committed(wrong,stores)
