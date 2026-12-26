"""Small, source-only regression tests for v11 proof obligations."""
import unittest
from unittest.mock import Mock
from . import header_exclusion, v11_suite


class GuardTests(unittest.TestCase):
    def test_no_accepted_header_overlap(self):
        results = header_exclusion.prove_guard()
        for offset in (28,68):
            self.assertEqual(results[f"forged_{offset}_accepted"], "unsat")
            self.assertEqual(results[f"forged_{offset}_without_header_rules"], "sat")

    def test_random_categories_can_mix_in_a_single_copy(self):
        def mixed(case):
            selected = [bool(bits & case["include"]) and not bits & case["exclude"]
                        for bits in case["flags"].values()]
            return any(selected) and not all(selected)
        self.assertTrue(any(mixed(case) for case in v11_suite.cases(27144646, 300)))

    def test_timeout_is_not_a_memory_fault(self):
        guest = Mock()
        guest.run.side_effect = RuntimeError("stopped early")
        with self.assertRaisesRegex(RuntimeError, "stopped early"):
            v11_suite.run_to_boundary(guest, {}, 0, expected_fault=0xa38326)

    def test_equal_final_state_cannot_hide_reordered_writes(self):
        writes = [(0,4,2), (4,4,2)]
        a = v11_suite.prefix(b"same", writes, None)
        b = v11_suite.prefix(b"same", writes[::-1], None)
        self.assertNotEqual(a["ordered_stores_sha256"], b["ordered_stores_sha256"])


class StackAndRelease(unittest.TestCase):
    def test_modular_distance_respects_exclusive_ends(self):
        from . import stack_alias
        self.assertEqual(stack_alias.distance_proof(),
                         dict(unsigned_lt="unsat",touch_is_not_overlap="sat"))

    def test_serial_success_cannot_override_missing_or_slower_timings(self):
        from .v11_evidence import release_checks
        dates = ("2200.01.01","2274.03.07","2310.03.25","2320.03.25")
        serial = {d:dict(pairs=[dict(observations_equal=True)]) for d in dates}
        gates = {d:dict(v11_matches_original=True,not_worse_than_v9=True,
                        matched_not_worse_than_v9=True) for d in dates}
        run = dict(trial=dict(inputs=[]),checkpoints=[1],retained_autosaves={"one":"digest"},
                   decisions_sha256="a",effects_sha256="b",errors_sha256="c")
        live = dict(bench=dict(gates=gates),serial=serial,
                    histories=dict(current_only=dict(same_observed_set=True)),
                    decade=dict(origDec10=run,v11Dec10=run.copy()))
        self.assertTrue(all(release_checks(live).values()))
        serial[dates[0]]["pairs"].append(dict(observations_equal=False))
        self.assertFalse(release_checks(live)["serial_ai"])
        serial[dates[0]]["pairs"].clear()
        self.assertFalse(release_checks(live)["serial_ai"])
        serial[dates[0]]["pairs"].append(dict(observations_equal=True))
        gates[dates[1]]["matched_not_worse_than_v9"] = None
        self.assertIsNone(release_checks(live)["matched_nonregression_vs_v9"])
        gates[dates[2]]["not_worse_than_v9"] = False
        self.assertFalse(release_checks(live)["nonregression_vs_v9"])
        live["decade"]["v11Dec10"]["retained_autosaves"] = {"one":"other"}
        self.assertFalse(release_checks(live)["default_decade"])
        del gates[dates[0]]
        with self.assertRaisesRegex(ValueError,"incomplete"):
            release_checks(live)
