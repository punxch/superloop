import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare_scope import proposals, source, verify_editor, verify_order, verify_window


class PairedScopes(unittest.TestCase):
    def test_revised_editor_requires_evidence_of_one_ordered_read_and_edit(self):
        read, edit = [dict(tool=name, target="relative", outcome="ok") for name in ("Read", "Edit")]
        writer = dict(tools_used=[read, edit])
        record = dict(observations=[dict(action="delegate", result=dict(writer=writer))])
        verify_editor(record)
        for tools in (None, [read], [edit, read], [read, read, edit], [read, dict(edit, tool="Write")],
                      [dict(read, outcome="error"), edit], [read, dict(edit, target="other")]):
            writer["tools_used"] = tools
            with self.assertRaises(ValueError):
                verify_editor(record)

    def test_quarantined_receipts_cannot_claim_a_backup(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            name = "P0123456789"
            folder = root / "windows" / name
            live = folder / "quarantined"
            live.mkdir(parents=True)
            (folder / "binding.json").write_text(json.dumps(dict(manifest="release")))
            jobs = {"J001": {"receipt": "OK"}, "J002": {"receipt": None}}
            (live / "status.json").write_text(json.dumps(dict(book=dict(frozen=True, jobs=jobs))))
            self.assertEqual(verify_window(source(root, name), "release"), jobs)
            with self.assertRaises(ValueError):
                verify_window(live, "wrong")
            (folder / "pin.json").write_text("{}")
            with self.assertRaises(ValueError):
                verify_window(live, "release")
            (folder / "backup").mkdir()
            with self.assertRaises(ValueError):
                source(root, name)

    def test_adjacent_runs_switch_first_version_after_each_pair(self):
        def run(n, start):
            return dict(round=1, alias=("pure", "database")[n // 2], mode="AB"[n % 2],
                        start_ns=start, elapsed_ns=9, mono_ns=start + 10)
        old = [run(n, t) for n, t in enumerate((0, 20, 50, 70))]
        new = [run(n, t) for n, t in enumerate((10, 30, 40, 60))]
        verify_order(old, new)
        for change in (dict(alias="web"), dict(start_ns=8), dict(elapsed_ns=12)):
            with self.assertRaises(ValueError):
                verify_order(old, [dict(new[0], **change), *new[1:]])
        with self.assertRaises(ValueError):
            verify_order(new, old)

    def test_both_reads_must_match_and_precede_grant(self):
        def scope(thread, at):
            read = dict(command="cat *.py", kind="read", output_sha256="input", exit=0)
            result = dict(role="scope", files=["units.py"], thread=thread, exit=0,
                          model="gpt-6.3-astra", evidence=[read],
                          usage=dict(input_tokens=20, output_tokens=3, cached_input_tokens=4))
            return dict(action="scope", adapter="codex_actor", started_us=at, ended_us=at+10,
                        group_closed=True, exit=0, actual=23, reserved=80_000, result=result)
        first, second = scope("one", 0), scope("two", 11)
        permit = dict(issued="op", call="id", mode="B", scope=["units.py"])
        writer = dict(action="delegate", operation_id="op", call_id="id", started_us=23)
        role = dict(input=20, output=3, cache_read=4, tokens=23, us=10)
        part = dict(roles=dict(scope1=role, scope2=role), threads=["one", "two"])
        rows = [first, second, permit, writer]
        self.assertEqual(proposals(dict(observations=rows), part), "input")
        conflicting = dict(second, result=dict(second["result"], files=["check.py"]))
        for invalid in ([first, permit, second, writer], [first, permit, writer],
                        [first, conflicting, permit, writer],
                        [first, scope("one", 11), permit, writer],
                        [first, dict(second, actual=22), permit, writer]):
            with self.assertRaises(ValueError):
                proposals(dict(observations=invalid), part)
        second["result"]["evidence"][0]["output_sha256"] = "other"
        with self.assertRaises(ValueError):
            proposals(dict(observations=rows), part)
