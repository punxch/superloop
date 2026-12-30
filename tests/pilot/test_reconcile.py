from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest


@unittest.skipUnless("SUPERLOOP_TEST_BIN" in os.environ, "set SUPERLOOP_TEST_BIN to the built CLI")
class Reconcile(unittest.TestCase):
    def setUp(self):
        self.binary = Path(os.environ["SUPERLOOP_TEST_BIN"]).resolve(strict=True)
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.job = "C0123456789-pure-S1-T1"
        self.call = self.job + "-call-1"
        component = self.root / "var/phase3-24c" / self.job
        (component / "repo").mkdir(parents=True)
        (component / "vault").mkdir()
        self.db = component / "vault/supervisor.sqlite3"
        self.file = component / "evidence.json"
        marker = dict(quarantined=True, retry=False)
        self.record = dict(job=self.job, state=dict(success=False), observations=[marker],
                           trial_receipts=[], proofs=[], unsettled=[self.call])
        self.file.write_text(json.dumps(self.record))
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                CREATE TABLE proof(id);
                CREATE TABLE trial_receipt(id);
                CREATE TABLE observations(data);
                CREATE TABLE calls(operation, call, role, reserved, actual, exit, start, end);
            """)
            db.execute("INSERT INTO observations VALUES (?)", (json.dumps(marker),))
            db.execute("INSERT INTO calls VALUES (?, ?, 'scope', 80000, NULL, NULL, 1, NULL)",
                       (self.job + "-op-1", self.call))
            db.commit()

    def query(self):
        def snapshot():
            return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        before = snapshot()
        result = subprocess.run([self.binary, "pilot", "reconcile", self.job], cwd=self.root,
                                capture_output=True, text=True)
        self.assertEqual(before, snapshot())
        return result

    def test_missing_terminal_stays_held_on_repeated_reads(self):
        first = self.query()
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.query()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout), dict(
            job=self.job, call_id=self.call, operation_id=self.job + "-op-1", reserved=80000,
            raw_actual=None, held=80000, supplemental=None, stage="unresolved", delivered=False))

    def test_rejects_conflicting_identity_or_evidence_and_open_journal(self):
        for patch in [dict(unsettled=["other"]), dict(job="other"), dict(trial_receipts=["ok"]),
                      dict(observations=[]), dict(state=dict(success=True))]:
            with self.subTest(patch=patch):
                self.file.write_text(json.dumps(self.record | patch))
                self.assertNotEqual(self.query().returncode, 0)
        self.file.write_text(json.dumps(self.record))
        self.db.with_name(self.db.name + "-wal").touch()
        self.assertNotEqual(self.query().returncode, 0)
