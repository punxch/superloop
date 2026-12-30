import json
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot"))
import author
import editor


class Editor(unittest.TestCase):
    def test_fixed_prompt_names_the_literal_path_for_both_tools(self):
        self.assertEqual(editor.INSTRUCTIONS, author.INSTRUCTIONS + (
            ' For both Read and Edit, set file_path to the literal relative path "units.py". '
            'Never construct or guess an absolute path. '
            'Wait for Read to succeed before Edit. Stop on tool error.'))

    def setUp(self):
        vault = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.grant = SimpleNamespace(vault=vault, refs={}, repo=vault / "repo")
        self.proof = dict(started_ns=1, pgid=2)
        self.meter = editor.Meter(self.grant, self.proof)

    def test_only_categories_survive_and_results_match_by_id(self):
        self.meter.observe(dict(type="assistant", message=dict(content=[
            dict(type="text", text="private"),
            dict(type="tool_use", name="Read", id="a", input=dict(file_path="/private/units.py")),
            dict(type="tool_use", name="Edit", id="b", input=dict(file_path="units.py", new_string="private")),
            dict(type="tool_use", name="Write", id="c", input=dict(file_path=str(self.grant.repo / "units.py"))),
            dict(type="tool_use", name="private", id="d", input=dict(command="private")),
        ])))
        self.meter.observe(dict(type="user", message=dict(content=[
            dict(type="tool_result", tool_use_id="b", content="private"),
            dict(type="tool_result", tool_use_id="a", is_error=True, content="denied"),
        ])))
        self.assertEqual(self.proof, dict(started_ns=1, pgid=2, tools_used=[
            dict(tool="Read", target="other", outcome="error"),
            dict(tool="Edit", target="relative", outcome="ok"),
            dict(tool="Write", target="absolute_same", outcome="unknown"),
            dict(tool="other", target="other", outcome="unknown"),
        ]))

    def test_malformed_tool_data_does_not_block_interrupted_usage_recovery(self):
        usage = dict(input_tokens=7, output_tokens=3)
        events = [
            dict(type="assistant", message=dict(id="private", model=author.buddy.MODEL,
                 usage=usage, content=[None, dict(type="tool_use", id=[], name={}, input=[]),
                                       dict(type="tool_use", id="a", name="Read", input=dict(file_path="units.py"))])),
            dict(type="user", message=dict(content=1)),
            dict(type="user", message=dict(content=[dict(type="tool_result", tool_use_id={}),
                 dict(type="tool_result", tool_use_id="a", is_error=False)])),
        ]
        for complete in (False, True):
            if complete:
                events.append(dict(type="result", subtype="success", usage=usage))
            proof = dict(started_ns=1, pgid=2)
            meter = editor.Meter(self.grant, proof)
            with tempfile.TemporaryFile() as stdout:
                stdout.write(b"\n".join(json.dumps(e).encode() for e in events))
                stdout.seek(0)
                meter.recover(SimpleNamespace(stdout=stdout, returncode=-signal.SIGKILL), proof)
            record = json.loads((self.grant.vault / "buddy-meter.json").read_text())
            self.assertEqual(record["state"], "final" if complete else "provisional")
            self.assertEqual(record["observations"][0]["usage"], usage)
            self.assertEqual(proof.get("usage"), usage if complete else None)
            self.assertEqual(proof["tools_used"][-1], dict(tool="Read", target="relative", outcome="ok"))
            self.assertNotIn("private", json.dumps([proof, record]))
