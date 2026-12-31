import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot"))
import author


class Author(unittest.TestCase):
    def setUp(self):
        self.args = ["--print", "--output-format", "json", "--permission-mode", "acceptEdits",
                     "--tools", "Read,Write,Edit", "--max-turns", "10", "--no-session-persistence",
                     "--setting-sources", "user", "--strict-mcp-config",
                     "--model", "deepseek-v4.1-flash", "Read units.py and edit it."]

    def test_task_stays_separate_and_every_bridge_option_survives(self):
        for extra in ([], ["--json-schema", '{"type":"object"}']):
            args = self.args[:-3] + extra + self.args[-3:]
            author.buddy.validate_args(args)
            proof = {}
            launch = object()
            with patch.object(author, "supervise") as run:
                author.write("grant", "environment", args, proof, launch=launch)
                run.assert_called_once_with("grant", "environment",
                                            [*args[:-1], "--system-prompt", author.INSTRUCTIONS, args[-1]],
                                            proof, launch=launch)
            self.assertEqual(proof, {"system_prompt_sha256":
                                      hashlib.sha256(author.INSTRUCTIONS.encode()).hexdigest()})

    def test_rejects_bridge_overrides(self):
        for flag in ("--system-prompt", "--append-system-prompt", "--system-prompt-file"):
            args = self.args[:-3] + [flag, "replacement"] + self.args[-3:]
            with self.assertRaises(author.buddy.Rejected):
                author.buddy.validate_args(args)

    def test_only_worker_redirected(self):
        for role, path in (("worker", "buddy.py"), ("leader", "delegate.py")):
            source = ROOT / "extensions/phase3-24c" / path
            with patch.object(author, "wrapper") as wrap:
                author.bind("target", source, "run", role, {"key": "value"})
                wrap.assert_called_once_with("target", Path(author.__file__) if role == "worker" else source,
                                             "run", role, {"key": "value"})
