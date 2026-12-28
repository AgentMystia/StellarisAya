"""Independent controls for the opening hive edict score and writer branch."""
from unittest import TestCase, skipUnless

from verification import edict_budget as edict


class EdictRecord(TestCase):
    def test_missing_duplicate_or_other_price(self):
        record = (b'\n\t\tempire_size=141\n\t\t\tai_has_scored_usable_edicts=yes\n'
                  b'\t\tlast_picked_tradition="tr_discovery_adopt"\n'
                  b'\t\ttraditions={ "tr_discovery_adopt" }\n')
        resources = b'\t\t\tai_usable_edict_resources=\n\t\t\t{\n\t\t\t\tunity=28.2\n\t\t\t}\n'
        edict.inspect_country(record + resources, edict.DISCOVERY)
        for addition in (b"", resources + resources, resources.replace(b"28.2", b"14.1")):
            with self.assertRaises(ValueError):
                edict.inspect_country(record + addition, edict.DISCOVERY)
        alternate = record.replace(b"discovery", b"subterfuge")
        edict.inspect_country(alternate, "tr_subterfuge_adopt")
        with self.assertRaises(ValueError):
            edict.inspect_country(alternate + resources, "tr_subterfuge_adopt")


STOCK = edict.PARENT.parent / "bootstrap/stellaris"
TRIAL = edict.PARENT / "build/static-recompile/candidates/v30d/stellaris"
COMMON = edict.PARENT.parent / "game/common"


@skipUnless(STOCK.is_file() and TRIAL.is_file() and (edict.PARENT / "tools/analysis/oracle.py").is_file()
            and COMMON.is_dir(), "requires local oracle, game scripts and both images")
class EdictReplay(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = edict.compare(STOCK, TRIAL, COMMON)

    def test_crossed_counter_inputs(self):
        rows = self.result["april"]
        self.assertEqual([row["draws"] for row in rows], [1, 0, 0, 1, 0, 0])
        for row in rows:
            if row["tradition"] == edict.DISCOVERY:
                self.assertEqual(row["fields"], [(0x47B8, 1), (0x47B9, 2820000)])
                self.assertEqual(row["calls"][-2:], [(0x18D79DF, 1410000), (0x18D79F4, 2820000)])
            else:
                self.assertEqual(row["fields"], [(0x47B8, 1)])

    def test_calendar_and_weight(self):
        controls = self.result["controls"]
        self.assertEqual([row["month"] for row in controls[:11] if row["draws"]], [0, 6, 9])
        self.assertEqual([row["fields"][-1][1] for row in controls[11:14]],
                         [2000000, 2800000, 2840000])
        self.assertEqual([row["draws"] for row in controls[14:17]], [0, 0, 1])
        self.assertEqual(controls[-1]["after"], 0)
