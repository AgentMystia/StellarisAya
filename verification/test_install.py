"""Positive and refusal tests with fixtures only, including a failed rename."""

import hashlib
from contextlib import redirect_stdout
from io import StringIO
import tempfile
import unittest
import sys
from pathlib import Path
from unittest.mock import patch

import aya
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

    def test_optional_candidates_rebuild_from_original(self):
        for label, option in (("ORDERED", "v10"), ("V11", "v11")):
            with self.subTest(option=option), patch.multiple(
                aya, ORIGINAL=self.orig, BACKUP=self.backup, **{label:self.sha, label+"_OUTPUT":self.image}
            ), redirect_stdout(StringIO()):
                aya.switch("install", self.installed, **{option:True})
                self.assertEqual(aya.original_source(self.installed), self.backup)
                aya.switch("restore", self.installed)
                self.expect_original()

    def test_default_v30d_keeps_v9_as_an_explicit_choice(self):
        self.assertEqual(aya.VERSION, "v30d")
        self.assertEqual(aya.OUTPUT, aya.ROOT/"build/v30d/stellaris")
        self.assertEqual(aya.V9_OUTPUT, aya.ROOT/"build/v9/stellaris")
        self.assertEqual(aya.V9, aya.patcher.RELEASE)
        self.assertNotEqual(aya.RELEASE, aya.V9)
        self.assertEqual(aya._variant(False, False)[:2], (aya.OUTPUT, aya.RELEASE))
        self.assertEqual(aya._variant(False, "v30d"), aya._variant(False, False))
        self.assertEqual(aya._variant(False, "v9")[:2], (aya.V9_OUTPUT, aya.V9))
        with self.assertRaises(ValueError):
            aya._variant(True, True)
        with self.assertRaises(ValueError):
            aya._variant(False, "v9-typo")

    def test_cli_defaults_and_explicit_selections(self):
        for action in ("build","verify","install"):
            for flags,output in (([],aya.OUTPUT),(["--v30d"],aya.OUTPUT),(["--v9"],aya.V9_OUTPUT),
                                 (["--v10"],aya.ORDERED_OUTPUT),(["--v11"],aya.V11_OUTPUT),
                                 (["--v13"],aya.V13_OUTPUT),(["--v17"],aya.V17_OUTPUT)):
                target = "switch" if action=="install" else "compile_and_check"
                args = ["aya.py",action,str(self.installed),*flags]
                with self.subTest(args=args), patch.object(sys,"argv",args), patch.object(aya,target) as f:
                    aya.main()
                    f.assert_called_once()
                    options = f.call_args.kwargs
                    self.assertEqual(aya._variant(options["v10"],options["v11"])[0],output)

    def test_legacy_switch_in_both_directions(self):
        old = self.directory / "old"
        old.write_bytes(b"v9")
        old_digest = hashlib.sha256(old.read_bytes()).hexdigest()
        with patch.multiple(aya, OUTPUT=self.image, RELEASE=self.sha, V9_OUTPUT=old, V9=old_digest,
                            ORIGINAL=self.orig, BACKUP=self.backup), redirect_stdout(StringIO()) as log:
            inode = self.backup.stat().st_ino
            for version, data in (("v9",b"v9"),(False,b"candidate"),("v9",b"v9"),("v30d",b"candidate")):
                with patch.object(sys,"argv",["aya.py","install",str(self.installed)]
                                             + (["--"+version] if version else [])):
                    aya.main()
                self.assertEqual(aya.original_source(self.installed),self.backup)
                self.assertEqual(self.installed.read_bytes(),data)
                self.assertEqual(self.backup.stat().st_ino,inode)
                aya.switch("status", self.installed)
            self.assertIn("v30d patch",log.getvalue())
            self.assertIn("v9 patch",log.getvalue())
            old.unlink()
            self.image.unlink()
            aya.switch("restore", self.installed)
            self.expect_original()

    def test_build_and_verify_require_the_same_proof(self):
        with patch.multiple(aya, OUTPUT=self.image, RELEASE=self.sha, ORIGINAL=self.orig,
                            BACKUP=self.backup), redirect_stdout(StringIO()):
            self.image.unlink()
            with patch.object(aya,"checked_release",side_effect=ValueError("failed proof")):
                for verify in (True, False):
                    with self.assertRaisesRegex(ValueError,"failed proof"):
                        aya.compile_and_check(self.installed,verify,0,1)
                    self.assertFalse(self.image.exists())
            self.expect_original()

    def test_v9_legacy_compiler_publishes_to_the_explicit_directory(self):
        old = self.image.parent/"v9"/"stellaris"
        default = self.image.read_bytes()
        def legacy(folder, raw, *, ordered, v11):
            self.assertFalse(ordered or v11)
            (folder/"stellaris").write_bytes(b"old")
        with patch.multiple(aya,OUTPUT=self.image,V9_OUTPUT=old,ORIGINAL=self.orig,
                            RELEASE=self.sha,V9=hashlib.sha256(b"old").hexdigest(),
                            BACKUP=self.backup), patch("patcher.build.make",side_effect=legacy), \
                patch("verification.layout.verify"), redirect_stdout(StringIO()):
            aya.compile_and_check(self.installed,False,0,1,v11="v9")
        self.assertEqual(old.read_bytes(),b"old")
        self.assertEqual(self.image.read_bytes(),default)
        self.expect_original()

    def test_verified_release_is_only_published_on_build(self):
        def release(source, folder):
            self.assertEqual(source,self.installed)
            folder.mkdir()
            (folder/"stellaris").write_bytes(b"candidate")
            return {},b"verified"
        old = self.image.parent/"v9"/"stellaris"
        self.image.unlink()
        with patch.multiple(aya,OUTPUT=self.image,V9_OUTPUT=old,ORIGINAL=self.orig,
                            RELEASE=self.sha,BACKUP=self.backup,checked_release=release), \
                patch("verification.motion_local.random_roots",return_value=28) as roots, \
                redirect_stdout(StringIO()):
            with patch.object(sys,"argv",["aya.py","verify",str(self.installed),
                                         "--count","7","--seed","123"]):
                aya.main()
            roots.assert_called_once_with(b"original",b"candidate",7,123)
            self.assertFalse(self.image.exists())
            aya.compile_and_check(self.installed,False,0,0)
            self.assertEqual(self.image.read_bytes(),b"candidate")
            self.assertFalse(old.exists())
            roots.assert_called_once()
        self.expect_original()

    def test_status_distinguishes_a_missing_backup(self):
        self.backup.unlink()
        self.installed.write_bytes(b"candidate")
        self.assertIn("backup missing",self.command("status"))
        self.assertFalse(self.backup.exists())

    def test_v13_install_and_rollback(self):
        with patch.multiple(aya, ORIGINAL=self.orig, V13=self.sha, V13_OUTPUT=self.image,
                            BACKUP=self.backup), redirect_stdout(StringIO()):
            self.assertEqual(aya._variant(False,"v13")[:2],(self.image,self.sha))
            aya.switch("install",self.installed,v11="v13")
            self.assertEqual(aya.original_source(self.installed),self.backup)
            self.assertEqual(self.installed.read_bytes(),b"candidate")
            aya.switch("restore",self.installed)
            self.expect_original()

    def test_isolated_builds(self):
        for variant, expected in (("v11s", (aya.STACK_OUTPUT, aya.V11S)),
                                  ("v12", (aya.V12_OUTPUT, aya.V12)),
                                  ("v12u", (aya.V12U_OUTPUT, aya.V12U)),
                                  ("v18", (aya.V18_OUTPUT, aya.patcher.V18)),
                                  ("v19", (aya.V19_OUTPUT, aya.patcher.V19)),
                                  ("v20", (aya.V20_OUTPUT, aya.patcher.V20))):
            self.assertEqual(aya._variant(False, variant)[:2], expected)
            with self.assertRaisesRegex(ValueError,"isolated"):
                aya.switch("install", self.installed, v11=variant)
            self.expect_original()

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

    def command(self, action):
        with patch.multiple(
            aya, OUTPUT=self.image, BACKUP=self.backup, ORIGINAL=self.orig,
            PREVIOUS=hashlib.sha256(b"v8").hexdigest(), RELEASE=self.sha,
        ), redirect_stdout(StringIO()) as log:
            aya.switch(action, self.installed)
        return log.getvalue()

    def test_upgrade_keeps_original(self):
        self.installed.write_bytes(b"v8")
        inode = self.backup.stat().st_ino
        self.assertIn("previous patch", self.command("status"))
        self.command("install")
        self.assertEqual(self.installed.read_bytes(), b"candidate")
        self.assertEqual(self.backup.stat().st_ino, inode)
        self.assertEqual(self.backup.read_bytes(), b"original")
        self.command("restore")
        self.expect_original()
        self.installed.write_bytes(b"v8")
        self.command("restore")
        self.expect_original()

    def test_release_output_does_not_replace_previous_build(self):
        previous = self.directory / "build" / "stellaris"
        previous.parent.mkdir()
        previous.write_bytes(b"v8")
        current = previous.parent / "v30d" / "stellaris"
        with patch.multiple(aya, OUTPUT=current, PREVIOUS_OUTPUT=previous, RELEASE=self.sha), \
                redirect_stdout(StringIO()):
            aya.publish(self.image)
            inode = current.stat().st_ino
            aya.publish(self.image)
            self.assertEqual(current.stat().st_ino, inode)
        self.assertEqual(current.read_bytes(), b"candidate")
        self.assertEqual(previous.read_bytes(), b"v8")

    def test_no_upgrade_without_original(self):
        self.installed.write_bytes(b"v8")
        self.backup.unlink()
        for action in ("install", "restore"):
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.command(action)
            self.assertEqual(self.installed.read_bytes(), b"v8")
            self.assertFalse(self.backup.exists())

    def test_unknown_previous_version(self):
        self.installed.write_bytes(b"unknown")
        for action in ("install", "restore"):
            with self.assertRaises(ValueError):
                self.command(action)
            self.assertEqual(self.installed.read_bytes(), b"unknown")


if __name__ == "__main__":
    unittest.main()
