"""Only local executables. The silent process revokes its own project after forking."""
import asyncio
import fcntl
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "extensions/pilot/scoped"))
import dispatch


class Runtime(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.run = self.root / "component"
        self.repo = self.run / "repo"
        self.vault = self.run / "vault"
        project = self.root / "project/vault"
        for folder in (project, self.repo, self.vault):
            folder.mkdir(parents=True)
        info = project.stat()
        permit = dict(project=dict(run="project", dev=info.st_dev, ino=info.st_ino),
                      expires=time.time() + 120)
        self.grant = SimpleNamespace(run=self.run, vault=self.vault, repo=self.repo, permit=permit,
            refs=dict(permit_ref="permit"), check=lambda baseline=True: None)
        self.env = dict(HOME=str(self.run))
        self.fake = self.run / "silent"
        self.fake.write_text(f"""#!{sys.executable} -IBS
import os, signal, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = os.fork()
if child:
    Path({str(self.run / "pids")!r}).write_text(f'{{os.getpid()}} {{child}}')
    Path({str(project / "cancel")!r}).touch()
time.sleep(5)
""")
        self.fake.chmod(0o700)

    def assert_reaped(self):
        for pid in (self.run / "pids").read_text().split():
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid), 0)

    def test_close_requires_a_positive_exit_check_even_after_transient_denial(self):
        launch = dispatch.Launch(self.grant)
        with patch.object(dispatch.buddy, "group_gone", side_effect=[PermissionError(), None]) as probe:
            launch.closed("sender", 42)
            self.assertEqual(probe.call_count, 2)
        with (patch.object(dispatch.buddy, "group_gone", side_effect=PermissionError()),
              patch.object(time, "monotonic", side_effect=[10, 13])):
            with self.assertRaises(PermissionError):
                launch.closed("review", 42)
        self.assertFalse((self.vault / "review-closed.json").exists())

    def test_cleanup_time_keeps_counting_against_the_shared_deadline(self):
        clock = dict(wall=1_000.0, mono=100.0)
        self.grant.permit["expires"] = clock["wall"] + 120
        with (patch.object(time, "time", side_effect=lambda: clock["wall"]),
              patch.object(time, "monotonic", side_effect=lambda: clock["mono"])):
            launch = dispatch.Launch(self.grant)
            launch.budget("sender")
            self.assertEqual(launch.remaining(), 120)
            # 停止后回收静默进程并等待进程组退出的 100 秒仍计入同一时限。
            clock["wall"] += 100
            clock["mono"] += 100
            self.assertEqual(launch.remaining(), 20)
            # 余量不足即停派；安全收尾耗时不会为下一步重置或延长时限。
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "execution_timeout"):
                launch.budget("review")
            self.assertEqual(launch.remaining(), 20)

    def test_rereview_cannot_reset_the_original_deadline(self):
        permit_ref = "a" * 64

        def sealed(expires):
            original = SimpleNamespace(
                run=self.run, vault=self.vault,
                permit=dict(mode="B", job_id=self.run.name, expires=expires),
                refs=dict(permit_ref=permit_ref, call_id="old-call", operation_id="old-op",
                          candidate_ref="candidate", contract_ref="contract"))
            request = dict(operation_id="new-op", call_id="new-call",
                           candidate_ref="candidate", contract_ref="contract")
            with patch.object(dispatch.buddy, "Grant", return_value=original), \
                 patch.object(dispatch.buddy, "validate_run"):
                return dispatch.SealedReview(self.run, request)

        dispatch.rack.put(self.vault / "review-allow.json",
                          dict(candidate_ref="candidate", permit_ref=permit_ref))
        near_expires = time.time() + 20
        near = sealed(near_expires)
        self.assertEqual(near.permit["expires"], near_expires)
        (self.vault / "revoked").write_text(permit_ref)
        owner = self.vault / "owner.lock"
        owner.write_text(permit_ref)
        launch = dispatch.Launch(near)
        launch.review_role = "rereview"
        with owner.open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "execution_timeout"):
                launch.budget("review")
        # 原许可时限再长，新复核窗口也最多沿用原时限并受 205 秒上限约束。
        far = time.time() + 10_000
        capped = sealed(far)
        self.assertLessEqual(capped.permit["expires"], time.time() + 205)
        self.assertLess(capped.permit["expires"], far)

    def test_project_cancel_reaps_silent_sender_and_descendants(self):
        with patch.object(dispatch.codex, "CODEX", self.fake):
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "revoked"):
                dispatch.turn(self.repo, self.env, "offline", review=False, launch=dispatch.Launch(self.grant))
        self.assert_reaped()

    def test_writer_can_only_report_closed_after_its_descendant_exits(self):
        proof = {}
        (self.vault / "editor-intent.json").write_text(json.dumps(
            dict(**self.grant.refs, role="editor", spent=123)))
        with patch.object(dispatch.buddy, "command", return_value=[self.fake]):
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "revoked"):
                dispatch.buddy.supervise(self.grant, self.env, [], proof, launch=dispatch.Launch(self.grant))
        self.assertTrue(proof["writer_closed"])
        self.assert_reaped()

    def test_too_little_time_for_review_and_cleanup_stops_before_sender(self):
        with (patch.object(dispatch.codex, "CODEX", self.fake),
              patch.object(time, "time", return_value=self.grant.permit["expires"] - 1)):
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "execution_timeout"):
                dispatch.turn(self.repo, self.env, "offline", review=False, launch=dispatch.Launch(self.grant))
        self.assertFalse((self.run / "pids").exists())

    def test_execution_timeout_reaps_a_running_turn_without_a_cancellation(self):
        self.fake.write_text(self.fake.read_text().replace(
            str(self.root / "project/vault/cancel"), str(self.run / "advance")))
        expires = self.grant.permit["expires"]
        def now():
            return expires - (59 if (self.run / "advance").exists() else 120)
        with patch.object(dispatch.codex, "CODEX", self.fake), patch.object(time, "time", side_effect=now):
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "execution_timeout"):
                dispatch.turn(self.repo, self.env, "offline", review=False, launch=dispatch.Launch(self.grant))
        self.assert_reaped()

    def test_writer_does_not_start_if_dispatch_spent_the_review_reserve(self):
        (self.vault / "editor-intent.json").write_text(json.dumps(
            dict(**self.grant.refs, role="editor", spent=40_001)))
        with patch.object(dispatch.buddy, "command", return_value=[self.fake]):
            with self.assertRaisesRegex(dispatch.rack.Rejected, "budget_exhausted"):
                dispatch.buddy.supervise(self.grant, self.env, [], {}, launch=dispatch.Launch(self.grant))
        self.assertFalse((self.run / "pids").exists())

    def test_bridge_wakes_on_revoke_even_without_exit_or_output(self):
        self.fake.write_text(self.fake.read_text().replace(
            "if child:", "if child:\n    signal.signal(signal.SIGTERM, signal.SIG_DFL)"))
        with patch.object(dispatch.rack, "NODE", self.fake):
            with self.assertRaisesRegex(dispatch.buddy.Rejected, "revoked"):
                asyncio.run(dispatch.edit(self.run, self.env, launch=dispatch.Launch(self.grant)))
        self.assert_reaped()

    def test_rereview_binds_the_restarted_supervisor_and_its_owner_lock(self):
        permit_ref = "a" * 64
        original = SimpleNamespace(
            run=self.run, vault=self.vault,
            permit=dict(mode="B", job_id=self.run.name, expires=time.time() + 120),
            refs=dict(permit_ref=permit_ref, call_id="old-call", operation_id="old-op",
                      candidate_ref="candidate", contract_ref="contract"))
        request = dict(operation_id="new-op", call_id="new-call",
                       candidate_ref="candidate", contract_ref="contract")
        dispatch.rack.put(self.vault / "review-allow.json",
                          dict(candidate_ref="candidate", permit_ref=permit_ref))
        self.enterContext(patch.object(dispatch.buddy, "Grant", return_value=original))
        self.enterContext(patch.object(dispatch.buddy, "validate_run"))
        review = dispatch.SealedReview(self.run, request)
        self.assertEqual(review.permit["supervisor"], os.getppid())
        (self.vault / "revoked").write_text(permit_ref)
        owner = self.vault / "owner.lock"
        owner.write_text(permit_ref)
        launch = dispatch.Launch(review)
        launch.review_role = "rereview"
        with owner.open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            launch.check()
        with self.assertRaisesRegex(dispatch.buddy.Rejected, "owner_gone"):
            launch.check()

    def test_review_stops_when_supervisor_drops_ownership_with_pid_still_alive(self):
        self.grant.permit["supervisor"] = os.getpid()
        owner = self.vault / "owner.lock"
        owner.write_text("permit")
        self.fake.write_text(self.fake.read_text().replace(
            str(self.root / "project/vault/cancel"), str(self.run / "release")))
        with (owner.open() as lock, patch.object(dispatch.codex, "CODEX", self.fake),
              patch.object(dispatch, "review_command", create=True, return_value=[self.fake])):
            fcntl.flock(lock, fcntl.LOCK_EX)
            check = os.getppid
            def drop_owner():
                if (self.run / "release").exists():
                    fcntl.flock(lock, fcntl.LOCK_UN)
                return check()
            with patch.object(os, "getppid", side_effect=drop_owner):
                with self.assertRaisesRegex(dispatch.buddy.Rejected, "owner_gone"):
                    dispatch.turn(self.repo, self.env, "offline", review=True, launch=dispatch.Launch(self.grant))
        self.assert_reaped()
