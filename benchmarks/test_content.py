"""Exercise the split between an installed package and active DLC."""
from pathlib import Path
import tempfile
import unittest

from . import content


class Content(unittest.TestCase):
    packages = {"Alpha": "dlc/a.dlc", "Beta": "dlc/b.dlc"}

    def test_host_and_local_separately(self):
        for mask in range(16):
            lines = [b"AYA_DLC_BEGIN"]
            for i in range(2):
                for j, scope in enumerate(("host", "local")):
                    value = "ON" if mask & (1 << (2*i+j)) else "OFF"
                    lines.append(f"[log]: AYA_DLC_{scope}_{i}_{value}".encode())
            lines.append(b"AYA_DLC_END")
            result = content.parse(b"\r\n".join(lines), b"", self.packages)
            for j, scope in enumerate(("host", "local")):
                expected = [k for i, k in enumerate(self.packages) if (mask >> j) & (1 << (2*i))]
                self.assertEqual(result[scope]["enabled"], expected)
                self.assertEqual(result[scope]["unknown"], [])

    def test_true_unknown_does_not_count_as_active(self):
        raw = b"AYA_DLC_BEGIN\nAYA_DLC_host_0_ON\nAYA_DLC_local_0_ON\nAYA_DLC_END"
        errors = b"[trigger]: host_has_dlc trigger at file: line: 1 is referencing an unknown DLC Alpha!"
        report = content.parse(raw, errors, {"Alpha": "dlc/a.dlc"})
        self.assertEqual(report["host"]["unknown"], ["Alpha"])
        self.assertEqual(report["host"]["enabled"], [])
        self.assertEqual(report["local"]["enabled"], ["Alpha"])

    def test_incomplete_report(self):
        valid = [b"AYA_DLC_BEGIN", b"AYA_DLC_host_0_ON", b"AYA_DLC_local_0_OFF",
                 b"AYA_DLC_host_1_OFF", b"AYA_DLC_local_1_OFF", b"AYA_DLC_END"]
        for i in range(len(valid)):
            for rows in (valid[:i]+valid[i+1:], valid[:i+1]+valid[i:]):
                with self.assertRaises(ValueError):
                    content.parse(b"\n".join(rows), b"", self.packages)
        with self.assertRaises(ValueError):
            content.parse(b"\n".join(valid[::-1]), b"", self.packages)

    def test_catalog_and_log_only_script(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            directory = root / "dlc/alpha"
            directory.mkdir(parents=True)
            (directory / "alpha.dlc").write_text('name = "Alpha"\narchive = "dlc/alpha/a.zip"')
            with self.assertRaises(ValueError):
                content.catalog(root)
            (directory / "a.zip").touch()
            packages = content.catalog(root)
            self.assertEqual(packages, {"Alpha": "dlc/alpha/alpha.dlc"})
            script = content.script(packages)
            self.assertEqual(script.count("log ="), 6)
            self.assertIn('local_has_dlc = "Alpha"', script)
            self.assertIn('host_has_dlc = "Alpha"', script)
