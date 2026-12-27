import json
import unittest
from copy import deepcopy

from . import controlled_history as h


def point(i=0):
    day, tick = divmod(8316846 + i, 10)
    return dict(state=dict(day=day, tick=tick, seed=1729, count=(2**32 - 5 + i) % 2**32, ai=1, workers=0),
                controllers=[[0x01000000, 3, 91, 10+i, 47], [2, None, None, None, None], [31, 0, 14, 12, 35]])


def encode(p):
    return json.dumps(p).encode() + b"\n"


class TestHistory(unittest.TestCase):
    def test_rolling_count_and_nonzero_phase(self):
        lines = (encode(point(i)) for i in range(3594))
        receipt = h.audit(lines, point(), point(3594))
        self.assertEqual((receipt["ticks"], receipt["controllers"], receipt["unattached"]),
                         (3594, 7188, 3594))

    def test_boundaries(self):
        self.assertEqual(h.day_number("2310.03.25"), 831684)
        self.assertEqual(h.day_number("2310.12.30") + 1, h.day_number("2311.01.01"))
        with self.assertRaisesRegex(ValueError, "date"):
            h.day_number("2310.12.31")

    def test_missed_reordered_or_extra_tick(self):
        for seq in ([0, 2], [0, 1, 1], [0], range(3595)):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                h.audit((encode(point(i)) for i in seq), point(), point(3594))

    def test_state(self):
        p = point()
        for key, bad in (("workers", 1), ("ai", 0), ("seed", 7), ("count", -1), ("tick", 10)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                nxt = point(1)
                nxt["state"][key] = bad
                h.audit([encode(p), encode(nxt)], p, point(3594))

    def test_country_rows(self):
        p = point()
        for bad in ([0, 4, 5, 6, 7], [2, 0, None, 0, 0], [2, True, 0, 0, 0], [32, 0, 0, 0, 2**32]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                q = deepcopy(p)
                q["controllers"][1] = bad
                h.validate(q)

    def test_two_saved_streams(self):
        save = dict(date="2310.03.25", tick=6, count=2**32-5, seed=1729, controllers=2, private=2,
                    private_sha256=h.digest([[91, 3], [14, 0]]), synced_sha256=h.digest([[47, 10], [35, 12]]))
        h.check_save(point(), save)
        for key in ("tick", "count", "seed", "controllers", "private", "private_sha256", "synced_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                h.check_save(point(), save | {key: 0})

    def test_transient_divergence_and_truncation(self):
        a = [encode(point(i)) for i in range(3)]
        for j in range(5):
            q = point(1)
            q["controllers"][-1][j] += 1
            b = [a[0], encode(q), a[2]]
            diff = h.first_difference(a, b)
            self.assertEqual((diff["field"], diff["index"], diff["position"]), ("controller", 1, 2))
        self.assertIsNone(h.first_difference(a, a))
        self.assertEqual(h.first_difference(a, a[:-1]), dict(index=2, field="length"))

    def test_clock_consumer(self):
        reading = dict(point="time", day=1, tick=2, seconds=1776104002, source=16777223, target=167772230)
        gate = dict(point="gate", day=1, tick=2, modulus=111, threshold=20, remainder=51, passed=False)
        self.assertEqual(h.audit_decisions(map(encode, [reading, gate])),
                         [[1, 2, 16777223, 167772230, 111, 20, False]])
        for seq in ([reading], [gate], [reading, reading], [reading, gate | {"remainder": 50}],
                    [reading, gate | {"passed": True}], [reading, gate | {"tick": 3}]):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                h.audit_decisions(map(encode, seq))
