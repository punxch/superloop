"""Local process tests for the A writer. Never run an actor or bill a call."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot"))
import direct_writer


class Writer(unittest.TestCase):
    def setUp(self):
        self.run = Path(self.enterContext(TemporaryDirectory())).resolve() / "component"
        self.vault = self.run / "vault"
        self.vault.mkdir(parents=True)
        (self.run / "repo").mkdir()
        self.target = self.run / "repo/units.py"
        self.target.write_bytes(b"original")
        self.refs = dict(job_id="component", step_id="1", attempt_id="1", call_id="call",
                         operation_id="op", epoch=1, permit_ref=sha256(b"permit").hexdigest())
        self.spec = dict(content="replacement", dev=self.target.stat().st_dev,
                         ino=self.target.stat().st_ino, baseline_ref=sha256(b"original").hexdigest(),
                         baseline_mtime_ns=self.target.stat().st_mtime_ns, expires=time.time() + 30)
        self.enterContext(patch.object(direct_writer.grant, "policy", return_value="offline"))

    def exercise(self, child_code):
        def local(profile):
            self.assertEqual(profile, "offline")
            return [sys.executable, "-IBS", "-c", child_code]
        with patch.object(direct_writer, "command", local):
            return direct_writer.sandbox(self.run, self.spec, lambda: None, self.refs)

    def test_interrupted_writer_is_reaped_and_not_a_delivery(self):
        with self.assertRaises(direct_writer.grant.Rejected):
            self.exercise("""import os,sys
sys.stdin.read()
with open('units.py','r+b') as f:
    f.write(b'part')
    f.flush()
    os.kill(os.getpid(), 9)
""")
        start = json.loads((self.vault / "direct-started.json").read_bytes())
        end = json.loads((self.vault / "direct-ended.json").read_bytes())
        self.assertFalse(start["writer_closed"])
        self.assertTrue(end["writer_closed"] and end["lock_released"])
        self.assertEqual(end["exit"], -9)
        self.assertEqual(start["pgid"], end["pgid"])
        self.assertNotEqual(end["pgid"], os.getpgrp())
        with self.assertRaises(ProcessLookupError):
            os.killpg(end["pgid"], 0)
        self.assertFalse((self.vault / "written.json").exists())
        self.assertEqual(self.target.read_bytes(), b"partinal")
        self.assertEqual(end["target_ref"], sha256(self.target.read_bytes()).hexdigest())
        for key, value in self.refs.items():
            self.assertEqual(start[key], value)
            self.assertEqual(end[key], value)

    def test_success_still_returns_normal_sandbox_proof(self):
        proof = self.exercise(direct_writer.grant.CHILD)
        end = json.loads((self.vault / "direct-ended.json").read_bytes())
        self.assertEqual(end["exit"], 0)
        self.assertTrue(end["writer_verified"])
        self.assertEqual(self.target.read_bytes(), b"replacement")
        self.assertEqual(proof, {k: end[k] for k in ("pgid", "writer_closed", "policy_ref")})

    def test_closed_message_without_matching_bytes_cannot_verify(self):
        with self.assertRaises(direct_writer.grant.Rejected):
            self.exercise("import sys; sys.stdin.read(); print('closed')")
        end = json.loads((self.vault / "direct-ended.json").read_bytes())
        self.assertFalse(end["writer_verified"])
        self.assertFalse((self.vault / "written.json").exists())

    def test_reused_start_record_prevents_writing(self):
        prior = self.vault / "direct-started.json"
        prior.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            self.exercise("import sys; sys.stdin.read(); open('units.py','wb').close()")
        self.assertEqual(self.target.read_bytes(), b"original")
        self.assertEqual(prior.read_bytes(), b"original")
        self.assertFalse((self.vault / "direct-ended.json").exists())
