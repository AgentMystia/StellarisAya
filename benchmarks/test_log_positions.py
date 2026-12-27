from unittest import TestCase
from . import log_positions as logs


class TestOrderedLog(TestCase):
    def test_moving_one_warning_is_not_a_match(self):
        items = [logs.AUDIO+b" one", b"[files.cpp:8] wait", b"[sound.cpp:17] next"]
        data = logs.compare(items,items[1:]+items[:1])
        self.assertTrue(data["same_contents"])
        self.assertTrue(data["same_non_audio_order"])
        self.assertNotEqual(data["A"],data["J"])
        self.assertEqual((data["first"],data["last"],data["changed"]),(1,3,3))
        self.assertFalse(logs.compare(items,items[::-1])["same_non_audio_order"])
        self.assertFalse(logs.compare(items,items[1:])["same_contents"])

    def test_cut_inside_record_rejected(self):
        raw = b"[12:30:05]start\nappend\nend\n"
        self.assertEqual(logs.split(raw[:-11],raw[:-4],raw),[[b"start"],[b"append"],[b"end"]])
        for prefix in (b"abc",raw[:8]):
            with self.assertRaises(ValueError):
                logs.split(prefix,raw[:-4],raw)
