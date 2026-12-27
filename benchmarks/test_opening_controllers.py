import json
from unittest import TestCase
from unittest.mock import patch

from . import opening_controllers as op
from .controlled_history import check_save,digest


class OpeningCase(TestCase):
    def setUp(self):
        self.actual = (7,13,41,29)
        self.opening = op.Opening(((1,None),(2,self.actual)))
        self.state = dict(day=792000,tick=0,count=31,seed=17,workers=0,ai=1)
        self.snap = dict(state=self.state,controllers=[[1,*op.ROW],[2,*self.actual]])
        self.save = dict(date="2200.01.01",tick=0,count=31,seed=17,controllers=1,private=1,
                         private_sha256=digest([[13,7]]),synced_sha256=digest([[29,41]]))

    def test_same_order_independent_expected_values(self):
        before = json.dumps(self.snap)
        self.opening.check_initial(self.snap,self.save)
        projected = self.opening.serialized(self.snap)
        check_save(projected,self.save)
        self.assertEqual(projected["controllers"][0],[1,None,None,None,None])
        with self.assertRaises(ValueError):
            check_save(self.snap,self.save)
        check_save(self.snap,self.opening.physical_checkpoint(self.save))
        self.assertEqual(before,json.dumps(self.snap))
        self.state["tick"] = 4
        self.assertIs(self.snap,self.opening.serialized(self.snap))

    def test_sentinel_and_active_mutations(self):
        for i in range(2):
            for j in range(5):
                bad = json.loads(json.dumps(self.snap))
                bad["controllers"][i][j] ^= 1
                with self.assertRaises(ValueError):
                    self.opening.check_initial(bad,self.save)
        with self.assertRaises(ValueError):
            self.opening.check_initial(self.snap,dict(self.save,private_sha256="other"))
        with self.assertRaises(ValueError):
            self.opening.serialized(dict(self.snap,controllers=self.snap["controllers"][:1]))

    def test_missing_or_duplicate_archive_rows(self):
        raw = (b"\ncountry=\n{\n\t1=\n\t{\n\t}\n\t2=\n\t{\n\t\tai=\n\t\t{\n"
               b"\t\t\tsynced_random_seed=29\n\t\t\tsynced_random_count=41\n"
               b"\t\t\trandom_seed=13\n\t\t\trandom_count=7\n\t\t}\n\t}\n}")
        self.assertEqual(tuple(op.roster(raw)),self.opening.rows)
        for other in (raw+raw,raw.replace(b"seed=13",b"seed_2=13"),raw.replace(b"count=7",b"count=7\n\t\t\trandom_count=3")):
            with self.assertRaises(ValueError):
                op.roster(other)
        with self.assertRaises(ValueError):
            op.Opening.from_archives(raw,raw)

    def test_changed_cadence_and_late_marker(self):
        # Isolate the extra-word checks. The two raw readers have separate tests.
        opening = op.Opening(tuple([(i,None) for i in range(54)]+[(54,self.actual)]))
        snap = dict(state=self.state,controllers=[[i,*op.ROW] for i in range(54)]+[[54,*self.actual]])
        lines = [json.dumps(snap).encode()]*3600
        rows = [(i,*op.MARKER) for i in range(54)]+[(54,7,13,1,1,1,41,29)]
        with patch.object(op.calendar,"audit",return_value={"unattached":0}):
            for k in (0,1,2,3,4):
                frames = [(None,rows.copy(),[]) for _ in range(5)]
                if k<4:
                    wrong = list(rows[53])
                    wrong[4] ^= 1
                    frames[k][1][53] = tuple(wrong)
                with patch.object(op.calendar,"frames",return_value=iter(frames)):
                    with self.assertRaisesRegex(ValueError,"marker payload or duration"):
                        opening.projection(b"",lines,self.save)
