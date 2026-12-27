import unittest
from copy import deepcopy

from . import year_checkpoints as y
from .test_controlled_history import point, encode
from .controlled_history import digest


def archive(i):
    snap = point(i)
    state = snap["state"]
    return dict(date=y.date_key(state["day"]), tick=state["tick"], count=state["count"],
                seed=state["seed"], controllers=2, private=2,
                private_sha256=digest([[91,3],[14,0]]),
                synced_sha256=digest([[47,10+i],[35,12]]))


class TestCheckpoints(unittest.TestCase):
    def setUp(self):
        self.saves = dict(ayastart=archive(0), ayaend=archive(3594))
        self.key = "autosave_2310.07.01"
        self.saves[self.key] = archive(956)
        self.requests = [([831685, 0, "Return"], point(4))]
        self.year = dict(before=point(), after=point(3594))

    def join(self, size=3594):
        return y.join(self.saves, self.requests, (encode(point(i)) for i in range(size)),
                      self.year, point(3594))

    def test_intermediate_snapshot(self):
        data = self.join()
        self.assertEqual(data["saves"][self.key], dict(index=956, error=None))
        self.assertTrue(data["stable_after_return"])
        self.assertTrue(data["responses"][0]["same_at_entry"])
        self.saves[self.key]["count"] += 1
        self.assertIn("global", self.join()["saves"][self.key]["error"])

    def test_preserves_changes_between_pause_and_next_tick(self):
        extra = deepcopy(self.requests[0])
        extra[1]["controllers"][0][1] += 1
        self.requests.append(extra)
        self.assertEqual([r["same_at_entry"] for r in self.join()["responses"]], [True,False])
        self.requests[0][0][1] += 1
        with self.assertRaisesRegex(ValueError, "prompt order"):
            self.join()

    def test_missing_and_unexpected_anchor(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.join(3593)
        self.saves["other"] = self.saves[self.key]
        with self.assertRaisesRegex(ValueError, "autosave key"):
            self.join()

    def test_prompt_identity_date_and_order(self):
        keys = [self.requests[0][0]]
        row = dict(action="respond", i=1, ns=104, stamp=[831685,0], key="Return",
                   label="2310.03.26\nPaused")
        def run(**edits):
            record = [dict(action="inspect", i=1, ns=102), row | edits]
            return y.responses(record, keys, {1:point(4)}, (101,105))
        self.assertEqual(run(),self.requests)
        for edits in [dict(ns=106),dict(label="2310.03.25 Paused"),dict(i=5),
                      dict(key="(600, 440)"),dict(stamp=[831685,1])]:
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                run(**edits)
