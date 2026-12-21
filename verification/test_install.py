"""Positive and refusal tests with fixtures only, including a failed rename."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from patcher import install


class TestSwap(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = d = Path(temp.name)
        self.installed = d / "installed"
        self.installed.write_bytes(b"original")
        self.installed.chmod(0o755)
        self.backup = d / "preserved/elf"
        self.image = d / "candidate"
        self.image.write_bytes(b"candidate")
        self.orig = hashlib.sha256(b"original").hexdigest()
        self.sha = hashlib.sha256(b"candidate").hexdigest()
        install.backup(self.installed, self.backup, self.orig)

    def swap(self):
        return install.replace(
            self.installed, self.backup, self.image, self.orig, self.orig, self.sha
        )

    def expect_original(self):
        self.assertEqual(self.installed.read_bytes(), b"original")
        self.assertEqual(list(self.directory.glob(".stellaris-aya-*")), [])

    def test_roundtrip(self):
        with self.installed.open("rb") as old:
            self.assertTrue(self.swap())
            self.assertEqual(old.read(), b"original")
            self.assertEqual(self.installed.read_bytes(), b"candidate")
        self.assertFalse(self.swap())
        self.assertEqual(self.installed.stat().st_mode & 0o777, 0o755)
        self.assertTrue(
            install.replace(
                self.installed, self.backup, self.backup, self.orig, self.sha, self.orig
            )
        )
        self.expect_original()
        self.assertFalse(self.installed.samefile(self.backup))

    def test_bad_image(self):
        self.image.write_bytes(b"other")
        with self.assertRaises(ValueError):
            self.swap()
        self.expect_original()

    def test_bad_backup(self):
        self.backup.chmod(0o700)
        self.backup.write_bytes(b"changed")
        self.backup.chmod(0o500)
        with self.assertRaises(ValueError):
            self.swap()
        self.expect_original()

    def test_update(self):
        self.installed.write_bytes(b"new release")
        with self.assertRaises(ValueError):
            self.swap()
        self.assertEqual(self.installed.read_bytes(), b"new release")

    def test_symlink(self):
        self.installed.unlink()
        self.installed.symlink_to(self.image)
        with self.assertRaises(OSError):
            self.swap()
        self.assertTrue(self.installed.is_symlink())

    def test_failed_rename(self):
        with patch.object(install.os, "replace", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                self.swap()
        self.expect_original()

    def test_started_during_staging(self):
        with patch.object(install, "ensure_closed", side_effect=[None, RuntimeError("fixture")]):
            with self.assertRaises(RuntimeError):
                self.swap()
        self.expect_original()


if __name__ == "__main__":
    unittest.main()
