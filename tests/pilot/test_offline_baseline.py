"""Synthetic release material only. No real installation or executable is required."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_v2 import Refused, digest
from offline_baseline import CURRENT, LEGACY, check_default, release


class BaselineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.base = self.root / "var/phase3-27"
        self.base.mkdir(parents=True)
        st = self.base.stat()
        self.idle = dict(version=CURRENT.version, manifest=CURRENT.manifest, phase="ready",
                         owner=0, window=None, root=[st.st_dev, st.st_ino])
        self.control = self.base / "control.json"
        self.control.write_text(json.dumps(self.idle))
        self.assets = [Path("asset")]
        rel = LEGACY.directory
        (self.root / rel).mkdir(parents=True)
        files = {self.assets[0]: b"asset", rel / "superloop": b"binary", rel / "README.md": b"guide"}
        for path, data in files.items():
            (self.root / path).write_bytes(data)
        manifest = json.dumps(dict(version=LEGACY.version, schema=1,
                                   files={str(k): digest(v) for k, v in files.items()})).encode()
        (self.root / rel / "manifest.json").write_bytes(manifest)
        self.pin = replace(LEGACY, binary=digest(b"binary"), manifest=digest(manifest), bundle=digest(b"bundle"))
        archive = self.root / self.pin.archive
        archive.write_bytes(b"bundle")
        Path(str(archive) + ".sha256").write_text(f"{self.pin.bundle}  {archive.name}\n")

    def test_only_registered_versions(self):
        self.assertEqual(release(CURRENT.version), CURRENT)
        self.assertEqual(release(LEGACY.version), LEGACY)
        for name in ("", "HEAD", "0.3.27", "0.3.27+4.4", "../other"):
            with self.assertRaises(ValueError):
                release(name)

    def test_legacy_target_never_reselects_host(self):
        before = check_default(self.root, CURRENT.version)
        with patch("offline_baseline.subprocess.check_output", return_value=self.pin.commit):
            self.pin.verify(self.root, self.assets)
        self.assertEqual(self.control.read_bytes(), before)
        with self.assertRaises(Refused):
            check_default(self.root, LEGACY.version)

    def test_wrong_tag_or_release_identity(self):
        with patch("offline_baseline.subprocess.check_output", return_value=CURRENT.commit):
            with self.assertRaisesRegex(Refused, "release tag"):
                self.pin.verify(self.root, self.assets)
        for wrong in (replace(self.pin, binary=CURRENT.binary), replace(self.pin, manifest=CURRENT.manifest)):
            with self.assertRaises(Refused):
                wrong.files(self.root, self.assets)
        with self.assertRaises(Refused):
            self.pin.files(self.root, [])

    def test_tampered_archive_even_with_new_checksum(self):
        archive = self.root / self.pin.archive
        archive.write_bytes(b"changed")
        Path(str(archive) + ".sha256").write_text(f"{digest(b'changed')}  {archive.name}\n")
        with patch("offline_baseline.subprocess.check_output", return_value=self.pin.commit):
            with self.assertRaisesRegex(Refused, "release archive"):
                self.pin.verify(self.root, self.assets)

    def test_tampered_installed_bytes(self):
        for file in (self.pin.directory / "superloop", self.pin.directory / "manifest.json", *self.assets):
            path = self.root / file
            data = path.read_bytes()
            path.write_bytes(data + b"!")
            with self.assertRaises(Refused):
                self.pin.files(self.root, self.assets)
            path.write_bytes(data)

    def test_host_must_still_be_idle_and_bound(self):
        for key, value in (("phase", "quarantined"), ("owner", 3), ("window", "any"),
                           ("manifest", LEGACY.manifest), ("root", [0, 0])):
            self.control.write_text(json.dumps({**self.idle, key: value}))
            with self.assertRaises(Refused):
                check_default(self.root, CURRENT.version)
