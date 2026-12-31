import asyncio
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

PILOT = Path(__file__).resolve().parents[2] / "extensions/pilot"
sys.path.insert(0, str(PILOT / "scoped"))
import dispatch


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.run = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.temp = self.run / "rack"
        self.temp.mkdir()

    def test_rack_selects_only_the_bound_bridge_and_worker(self):
        rack = dispatch.rack
        self.assertIs(dispatch.author.rack, rack)

        def prepare():
            permit = dict(call_id="call", operation_id="op", epoch=1)
            _, label = rack.setup(self.run, self.temp, permit)
            self.assertIs(rack.delegate, dispatch.dispatch)
            spec = self.temp / "task.json"
            self.assertEqual(json.loads(spec.read_text())["task_label"], label)
            config = tomllib.loads((self.temp / "leader/.codex/config.toml").read_text())
            self.assertNotIn("mcp_servers", config)
            self.assertFalse(config["permissions"]["public"]["network"]["enabled"])
            self.assertEqual(config["permissions"]["public"]["filesystem"],
                             {":minimal": "read", str(self.temp / "review-empty"): "read"})
            self.assertNotIn(str(self.run / "repo"), str(config))
            self.assertEqual(config["web_search"], "disabled")
            for key in ("apps", "plugins", "browser_use", "computer_use", "external_agent_memory_import",
                        "shell_tool", "unified_exec"):
                self.assertFalse(config["features"][key])
            sender = tomllib.loads((self.temp / "sender/.codex/config.toml").read_text())
            self.assertEqual(config["project_doc_max_bytes"], 0)
            self.assertEqual(sender["project_doc_max_bytes"], 0)
            self.assertEqual(sender["permissions"]["public"]["filesystem"],
                             {":minimal": "read", str(self.temp / "empty"): "read"})
            self.assertFalse(sender["permissions"]["public"]["network"]["enabled"])
            self.assertFalse(sender["features"]["shell_tool"])
            self.assertFalse(sender["features"]["unified_exec"])
            self.assertNotIn(str(self.run / "repo"), str(sender))
            binding = rack.load(self.temp / "binding.json")
            server = sender["mcp_servers"]["workbuddy_bridge"]
            self.assertEqual(server["enabled_tools"], ["workbuddy_execute"])
            self.assertEqual(server["args"], [str(PILOT / "scoped/enqueue.mjs"),
                                              str(self.temp / "accepted.json"), binding["ticket"]])
            self.assertNotIn("env", server)
            self.assertEqual(binding["editor"]["WORKBUDDY_ALLOWED_ROOTS"], str(self.run / "repo"))
            self.assertNotIn("WORKBUDDY_TASK_DB_PATH", binding["editor"])
            self.assertNotIn("WORKBUDDY_APPROVAL_KEY_PATH", binding["editor"])
            self.assertNotIn("WORKBUDDY", str(binding["review"]))
            prompt = rack.load(self.temp / "input.json")["task"]
            self.assertIn(binding["ticket"], prompt)
            self.assertNotIn(label, prompt)
            self.assertNotIn(str(self.run), prompt)
            self.assertNotIn(binding["ticket"], str(config))
            spec = rack.load(self.temp / "task.json")
            self.assertEqual(spec["scope"]["allowed_paths"], ["units.py"])
            self.assertEqual(spec["scope"]["max_changed_files"], 1)
            self.assertNotIn(binding["ticket"], str(spec))
            self.assertNotIn("units.py", prompt)
            self.assertIn(str(dispatch.HERE), (self.temp / "bin/codebuddy").read_text())
            self.assertIn(str(dispatch.HERE), (self.temp / "bin/codex").read_text())

        with (patch.object(sys, "argv", ["dispatch.py", str(self.run), "delegate"]),
              patch.object(dispatch.delegate.variant, "load_step", return_value=SimpleNamespace(trial=False, limit=12)),
              patch.multiple(rack.codex, AUTH=self.temp / "unused", probe=lambda *_: {"exit": 0}),
              patch.multiple(rack, main=prepare, setup=rack.setup, delegate=rack.delegate, wrapper=rack.wrapper),
              patch.object(dispatch.rack, "leader", rack.leader)):
            dispatch.main()

    def test_worker_removes_write_after_vendor_argument_validation(self):
        args = ["--print", "--output-format", "json", "--permission-mode", "acceptEdits",
                "--tools", "Read,Write,Edit", "--max-turns", "10", "--no-session-persistence",
                "--setting-sources", "user", "--strict-mcp-config", "--model", dispatch.buddy.MODEL, "task"]
        dispatch.buddy.validate_args(args)
        with patch.object(dispatch.author, "supervise") as supervise:
            grant = SimpleNamespace(permit={})
            dispatch.write(grant, "env", args, {})
            forwarded = supervise.call_args.args[2]
            self.assertEqual(forwarded[5:7], ["--tools", "Read,Edit"])
            self.assertEqual(forwarded[-1], "task")
            self.assertEqual(args[6], "Read,Write,Edit")
            args[6] = "Shell"
            with self.assertRaises(dispatch.buddy.Rejected):
                dispatch.write(grant, "env", args, {})
            supervise.assert_called_once()

    def test_text_success_requires_the_same_private_invocation(self):
        result = dict(thread="dispatch", bridge=dict(invocation_id="first"))
        wake = dict(parent="dispatch", invocation_id="first")
        marker = self.temp / "wake.json"
        with patch.object(dispatch.delegate, "delegate_rack", return_value=result):
            for invalid in [dict(invocation_id="other"), dict(parent="other"), dict(extra=True)]:
                marker.write_text(json.dumps(wake | invalid))
                with self.assertRaises(dispatch.rack.Rejected):
                    dispatch.dispatch(self.run, self.temp)
            marker.write_text(json.dumps(wake))
            self.assertEqual(dispatch.dispatch(self.run, self.temp)["thread"], "dispatch")


class Completion(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.run = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.temp = self.run / "rack"
        self.temp.mkdir()
        self.vault = self.run / "vault"
        self.repo = self.run / "repo"
        self.vault.mkdir()
        self.repo.mkdir()
        self.label = "sl324-" + self.run.name.lower()
        self.refs = dict(epoch=1, call_id="c", operation_id="op", permit_ref="permit",
                         public_ref="public", baseline_ref="original", contract_ref="contract")
        self.grant = SimpleNamespace(run=self.run, vault=self.vault, repo=self.repo, refs=self.refs,
            diff=lambda: b"diff --git a/units.py b/units.py\n",
            permit=dict(mode="B", job_id=self.run.name, baseline_ref="original"))
        self.grant.check = self.check
        self.binding = dict(**self.refs, sender={"HOME": "sender"}, editor={"HOME": "private"},
            review={"HOME": "review"}, ticket="opaque", label=self.label)
        dispatch.rack.put(self.temp / "binding.json", self.binding)
        self.accepted = dict(task_id="opaque", status="accepted")
        self.actor = self.enterContext(patch.object(dispatch.buddy, "Grant", return_value=self.grant))
        self.enterContext(patch.object(dispatch.buddy, "group_gone"))
        self.enterContext(patch.object(dispatch.delegate.variant, "load_step", return_value=SimpleNamespace(limit=9)))
        self.enterContext(patch.object(dispatch, "public_check", return_value=b"SL324_PUBLIC_OK\n"))
        self.enterContext(patch.object(dispatch, "turn", side_effect=self.turn))
        self.enterContext(patch.object(dispatch, "request_review", side_effect=self.approve))
        self.original_edit = dispatch.edit
        self.enterContext(patch.object(dispatch, "edit", side_effect=self.edit))
        self.calls = []
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.fault = None

    async def approve(self, launch, audit, diff, first, claimed):
        invocation = audit["invocation_id"]
        dispatch.buddy.create(self.vault / "review-units.py", b"candidate")
        dispatch.buddy.create(self.vault / "review.patch", diff)
        dispatch.rack.put(self.vault / "review-allow.json", dict(permit_ref="permit", invocation_id=invocation,
                          candidate_ref=dispatch.buddy.digest(b"candidate"), diff_ref=dispatch.buddy.digest(diff)))

    def check(self, baseline=True):
        if (self.vault / "cancel").exists():
            raise dispatch.buddy.Rejected("revoked")
        return b"candidate", None, SimpleNamespace(st_mtime_ns=101, st_ctime_ns=102)

    def turn(self, cwd, env, prompt, *, review, launch):
        self.calls.append((env["HOME"], prompt))
        if review:
            self.assertEqual(cwd, self.temp / "review-empty")
            self.assertTrue((self.temp / "wake.json").is_file())
            if self.fault == "review_crash":
                raise dispatch.rack.Rejected("leader_exit")
            if self.fault == "cancel_review":
                (self.vault / "cancel").touch()
            for text in ("opaque", "private", self.label, "first-thread", "workbuddy_execute", "author-text"):
                self.assertNotIn(text, prompt)
        else:
            self.assertEqual(cwd, self.temp / "empty")
            dispatch.rack.put(self.temp / "accepted.json", self.accepted)
        return dict(thread="review-thread" if review else "first-thread", model="m",
                    usage=dict(input_tokens=6 if review else 4, output_tokens=1, cached_input_tokens=2)), []

    async def edit(self, temp, env, *, launch):
        self.assertEqual(env, self.binding["editor"])
        self.assertTrue((temp / "claimed.json").exists())
        self.started.set()
        await self.release.wait()
        if self.fault == "failure":
            return 1
        if self.fault == "wrong_parent":
            (temp / "claimed.json").write_text('{"thread":"other"}')
        (self.vault / "used").write_text("permit")
        audit = dict(task_label=self.label, invocation_id="unique", operation="execute", outcome="completed",
                     cwd=str(self.repo), changed_files=1)
        dispatch.rack.put(temp / "bridge.jsonl", audit)
        dispatch.rack.put(temp / "outcome.json", dict(task_label=self.label,
            invocation_id="other" if self.fault == "wrong_call" else "unique"))
        writer = dict(**self.refs, pgid=1, writer_verified=True, writer_closed=True,
                      candidate_mtime_ns=101, candidate_ctime_ns=102,
                      candidate_ref=dispatch.buddy.digest(b"candidate"), exit=0,
                      usage=dict(input_tokens=7, output_tokens=3), summary="author-text")
        if self.fault == "wrong_epoch":
            writer["epoch"] += 1
        if self.fault == "drift":
            writer["candidate_ctime_ns"] += 1
        if self.fault == "exhausted":
            writer["usage"]["input_tokens"] = 200000
        dispatch.rack.put(self.vault / "written.json", writer)
        return 0

    async def test_exit_wakes_one_fresh_review_without_polling(self):
        parent = asyncio.create_task(dispatch.cycle(self.run, self.temp, "private"))
        await asyncio.wait_for(self.started.wait(), 2)
        self.assertFalse(parent.done())
        self.assertEqual(self.calls, [("sender", "private")])
        self.release.set()
        await asyncio.wait_for(parent, 2)
        self.assertEqual([home for home, _ in self.calls], ["sender", "review"])
        result = dispatch.rack.load(self.temp / "leader.json")
        self.assertEqual(result["usage"], dict(input_tokens=10, output_tokens=2, cached_input_tokens=4))
        self.assertLessEqual(result["started_ns"], result["wake_ns"])
        self.assertLessEqual(result["wake_ns"], result["ended_ns"])

    async def rejected(self, fault):
        self.fault = fault
        self.release.set()
        with self.assertRaises((dispatch.buddy.Rejected, dispatch.rack.Rejected, FileExistsError)):
            await dispatch.cycle(self.run, self.temp, "private")
        self.assertEqual(self.calls, [("sender", "private")])
        self.assertFalse((self.temp / "leader.json").exists())

    async def test_cancel_during_edit_disposes_late_completion(self):
        parent = asyncio.create_task(dispatch.cycle(self.run, self.temp, "private"))
        await asyncio.wait_for(self.started.wait(), 2)
        (self.vault / "cancel").touch()
        self.release.set()
        with self.assertRaises(dispatch.buddy.Rejected):
            await parent
        self.assertEqual(len(self.calls), 1)
        self.assertFalse((self.temp / "wake.json").exists())

    async def test_cancel_project_during_component_suppresses_wake(self):
        project = Path(self.enterContext(TemporaryDirectory(dir=self.run.parent))).resolve()
        vault = project / "vault"
        vault.mkdir()
        info = vault.stat()
        self.grant.permit["project"] = dict(run=project.name, dev=info.st_dev, ino=info.st_ino)
        parent = asyncio.create_task(dispatch.cycle(self.run, self.temp, "private"))
        await asyncio.wait_for(self.started.wait(), 2)
        (vault / "cancel").touch()
        self.release.set()
        with self.assertRaises(dispatch.buddy.Rejected):
            await parent
        self.assertEqual(len(self.calls), 1)
        self.assertFalse((self.temp / "wake.json").exists())

    async def test_project_cancel_after_wake_prevents_review_launch(self):
        project = Path(self.enterContext(TemporaryDirectory(dir=self.run.parent))).resolve()
        vault = project / "vault"
        vault.mkdir()
        info = vault.stat()
        self.grant.permit["project"] = dict(run=project.name, dev=info.st_dev, ino=info.st_ino)
        publish = dispatch.rack.put
        def cancel_at_wake(path, record):
            publish(path, record)
            if path.name == "wake.json":
                (vault / "cancel").touch()
        with patch.object(dispatch.rack, "put", side_effect=cancel_at_wake):
            await self.rejected(None)

    async def test_host_disappears_between_wake_and_review(self):
        # End the dispatch turn normally, then lose the Rack parent.
        with patch.object(os, "getppid", side_effect=lambda:
                          1 if (self.temp / "wake.json").exists() else 999):
            await self.rejected(None)

    async def test_query_timeout_does_not_cancel_pending_work(self):
        parent = asyncio.create_task(dispatch.cycle(self.run, self.temp, "private"))
        await asyncio.wait_for(self.started.wait(), 2)
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(parent), 0)
        self.release.set()
        await asyncio.wait_for(parent, 2)
        self.assertEqual([role for role, _ in self.calls], ["sender", "review"])

    async def test_host_must_authorize_this_candidate_before_review(self):
        # An old approval cannot authorize the current candidate.
        dispatch.rack.put(self.vault / "review-allow.json", {"invocation_id": "other"})
        self.release.set()
        with self.assertRaises((dispatch.rack.Rejected, dispatch.buddy.Rejected)):
            await dispatch.cycle(self.run, self.temp, "private")
        self.assertEqual(self.calls, [])

    async def test_replaced_parent_claim(self):
        await self.rejected("wrong_parent")

    async def test_candidate_metadata_changed(self):
        await self.rejected("drift")

    async def test_wrong_ticket_never_launches_an_editor(self):
        self.accepted["task_id"] = "other"
        await self.rejected(None)
        self.assertFalse(self.started.is_set())

    async def test_orphan_evidence_stops_before_any_paid_call(self):
        self.release.set()
        for path in [self.temp / x for x in ("accepted.json", "claimed.json", "outcome.json",
                                             "wake.json", "leader.json", "bridge.jsonl")] + [
                                                 self.vault / x for x in ("written.json","review-closed.json",
                                                 "rereview-intent.json","worker-closed.json","review.patch",
                                                 "review-units.py","rereview-closed.json")]:
            with self.subTest(path=path.name):
                path.touch()
                with self.assertRaises((dispatch.rack.Rejected, FileExistsError)):
                    await dispatch.cycle(self.run, self.temp, "private")
                self.assertEqual(self.calls, [])
                self.assertFalse(self.started.is_set())
                path.unlink()

    async def test_consumed_attempt_never_restarts_the_dispatcher(self):
        (self.vault / "used").touch()
        with self.assertRaises(dispatch.rack.Rejected):
            await dispatch.cycle(self.run, self.temp, "private")
        self.assertEqual(self.calls, [])
        self.assertFalse(self.started.is_set())

    async def test_crash_after_wake_never_replays_the_attempt(self):
        self.fault = "review_crash"
        self.release.set()
        for _ in range(2):
            with self.assertRaises(dispatch.rack.Rejected):
                await dispatch.cycle(self.run, self.temp, "private")
        self.assertEqual([h for h, _ in self.calls], ["sender", "review"])
        self.assertTrue((self.temp / "wake.json").is_file())
        self.assertFalse((self.temp / "leader.json").exists())

    async def test_cancel_during_review_never_publishes_success(self):
        self.fault = "cancel_review"
        self.release.set()
        with self.assertRaises(dispatch.buddy.Rejected):
            await dispatch.cycle(self.run, self.temp, "private")
        self.assertFalse((self.temp / "leader.json").exists())
        self.assertEqual(len(self.calls), 2)

    async def test_cancellation_of_waiter_reaps_bridge_before_return(self):
        waiting = asyncio.Event()
        proc = Mock(returncode=None)
        async def wait():
            if not waiting.is_set():
                waiting.set()
                await asyncio.Future()
            return -15
        proc.wait = AsyncMock(side_effect=wait)
        # Exercise the real wait/finally path, with no child or model process.
        with patch.object(asyncio, "create_subprocess_exec", new=AsyncMock(return_value=proc)):
            task = asyncio.create_task(self.original_edit(self.temp, self.binding["editor"],
                                                          launch=dispatch.Launch(self.grant)))
            await asyncio.wait_for(waiting.wait(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 2)
        proc.terminate.assert_called_once()
        self.assertEqual(proc.wait.await_count, 2)
        proc.kill.assert_not_called()
        self.assertFalse((self.temp / "wake.json").exists())

    async def test_no_wake_after_failure(self):
        (self.repo / "units.py").write_text("changed")
        await self.rejected("failure")
        self.assertEqual(dispatch.rack.load(self.temp / "usage.json")["thread"], "first-thread")

    async def test_forged_public_marker_never_reaches_review(self):
        with patch.object(dispatch, "public_check", return_value=b"SL324_PUBLIC_OK\nextra\n"):
            await self.rejected(None)
        self.assertEqual(dispatch.rack.load(self.temp / "usage.json")["thread"], "first-thread")

    async def test_authorized_patch_replaced_during_check_prevents_review(self):
        def replace_patch(*_):
            (self.vault / "review.patch").unlink()
            (self.vault / "review.patch").write_bytes(b"other")
            return b"SL324_PUBLIC_OK\n"
        with patch.object(dispatch, "public_check", side_effect=replace_patch):
            await self.rejected(None)

    async def test_authorized_bytes_replaced_during_check_prevent_review(self):
        def replace_source(*_):
            (self.vault / "review-units.py").unlink()
            (self.vault / "review-units.py").write_bytes(b"other")
            return b"SL324_PUBLIC_OK\n"
        with patch.object(dispatch, "public_check", side_effect=replace_source):
            await self.rejected(None)

    async def test_oversized_diff_is_never_truncated_into_review(self):
        self.grant.diff = lambda: b"+" * 16385
        await self.rejected(None)

    async def test_wrong_call(self):
        await self.rejected("wrong_call")

    async def test_stale_epoch(self):
        await self.rejected("wrong_epoch")

    async def test_exhausted_budget(self):
        await self.rejected("exhausted")
