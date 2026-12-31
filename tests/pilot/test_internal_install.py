"""In-memory installer checks. No host archive, mount or credentials required."""

from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
from internal_install import BOOT, ReleasePins
from protected_fs import Refused


PROGRAM = "releases/demo/superloop"
MANIFEST = "releases/demo/manifest.json"
PAYLOAD = b"offline sample"
INDEX = json.dumps(dict(schema=1, target="aarch64-apple-darwin", version="demo",
                        files={PROGRAM: sha256(PAYLOAD).hexdigest()})).encode()


def unpack(entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        for name, data in entries:
            item = tarfile.TarInfo(name)
            if data is None:
                item.type, item.linkname = tarfile.SYMTYPE, PROGRAM
                tar.addfile(item)
            else:
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
    blob = stream.getvalue()
    pins = ReleasePins("demo", sha256(blob).hexdigest(), sha256(INDEX).hexdigest())
    return pins.unpack(blob)


class InternalInstallTests(unittest.TestCase):
    def setUp(self):
        self.files = [(PROGRAM, PAYLOAD), (MANIFEST, INDEX)]

    def test_boot_policy_comes_only_from_the_installer(self):
        self.assertEqual(unpack(self.files), {Path(PROGRAM): PAYLOAD, Path(MANIFEST): INDEX,
                                              Path("boot.json"): BOOT})
        with self.assertRaisesRegex(Refused, "release identity"):
            unpack(self.files + [("boot.json", BOOT)])

    def test_unlisted_missing_and_changed_bytes(self):
        for entries in (self.files + [("extra", b"")], self.files[:1], self.files[1:],
                        [(PROGRAM, PAYLOAD + b"!"), self.files[1]]):
            with self.subTest(files=len(entries)), self.assertRaises(Refused):
                unpack(entries)

    def test_duplicate_noncanonical_and_link_members(self):
        for name, value in ((PROGRAM, PAYLOAD), ("../outside", b""), ("/absolute", b""),
                            ("nested//file", b""), ("alias", None)):
            with self.subTest(name=name), self.assertRaisesRegex(Refused, "archive member"):
                unpack(self.files + [(name, value)])


if __name__ == "__main__":
    unittest.main()
