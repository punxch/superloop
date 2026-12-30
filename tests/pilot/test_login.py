"""Synthetic, non-executable files only. No OS login or pilot processes."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from login_fixture import AREA, NEW, Denied, Profile, inventory, package


class LoginChecks(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.work = Path(fixture.name).resolve()
        self.root = self.work / "stand-in/isolated"
        (self.root / AREA / "windows").mkdir(parents=True)
        (self.root / package.REL).mkdir(parents=True)
        (self.root / package.BIN).write_bytes(b"fixture")
        (self.root / package.REL / "manifest.json").write_bytes(b"{}")
        (self.root / AREA / "control.json").write_text(json.dumps(
            dict(version=NEW, owner=0, phase="ready", window=None)))
        self.profile = Profile(self.work)

    def test_preexisting_settings_never_overwritten(self):
        self.profile.entry.write_bytes(b"unrelated")
        before = inventory(self.profile.prefs)
        with self.assertRaises(FileExistsError):
            self.profile.register()
        self.assertEqual(inventory(self.profile.prefs), before)

    def test_withdrawal_preserves_foreign_replacements(self):
        self.profile.register()
        self.profile.entry.write_bytes(b"replacement")
        with self.assertRaisesRegex(Denied, "settings"):
            self.profile.revoke()
        self.assertEqual(self.profile.entry.read_bytes(), b"replacement")

    def test_link_replacement_is_not_a_valid_registration(self):
        self.profile.register()
        link = self.profile.entry
        other = self.work / "other"
        link.rename(other)
        link.symlink_to(other)
        with self.assertRaisesRegex(Denied, "settings"):
            self.profile.revoke()
        self.assertTrue(link.is_symlink())
        self.assertEqual(other.read_bytes(), self.profile.data)

    def test_revoke_is_idempotent_and_late_login_stays_off(self):
        self.profile.register()
        self.profile.revoke()
        self.profile.revoke()
        self.assertEqual(inventory(self.profile.prefs), self.profile.before)
        with self.assertRaisesRegex(Denied, "revoked"):
            self.profile.evaluate("another-login", os.geteuid())
        with self.assertRaisesRegex(Denied, "revoked"):
            self.profile.register()

    def test_unsuccessful_trigger_is_not_retried(self):
        with self.assertRaisesRegex(Denied, "user"):
            self.profile.evaluate("once", os.geteuid() + 1)
        self.profile.register()
        with self.assertRaisesRegex(Denied, "already checked"):
            self.profile.evaluate("once", os.geteuid())
