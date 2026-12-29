import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot"))
import delegate
import project_git


def count(inputs, outputs, cached):
    return dict(input_tokens=inputs, output_tokens=outputs, cached_input_tokens=cached)


def mark(second, values):
    return dict(type="event_msg", timestamp=f"2026-12-29T00:00:{second:02d}Z",
                payload=dict(type="token_count", info=dict(total_token_usage=values)))


def done(kind, **details):
    item = dict(type=kind, **details)
    return dict(type="event_msg", payload=dict(type="item_completed", item=item))


class LeaderUsage(unittest.TestCase):
    def test_cumulative_events_do_not_duplicate_charges_or_expose_content(self):
        terminal = count(42, 12, 20)
        events = [
            dict(type="response_item", payload=dict(type="custom_tool_call", input="ALL_TOOLS")),
            mark(1, count(6, 2, 0)),
            mark(1, count(6, 2, 0)),
            done("McpToolCall", tool="workbuddy_execute", arguments="private"),
            mark(2, count(15, 5, 6)),
            done("CommandExecution", aggregated_output="private"),
            mark(3, count(25, 9, 10)),
            done("CommandExecution", aggregated_output="private"),
            mark(4, count(34, 11, 15)),
            done("AgentMessage", phase="final_answer", content="private"),
            mark(5, terminal),
        ]
        rows = delegate.stages(events, terminal)
        self.assertEqual([r["stage"] for r in rows], ["discovery", "delegate", "diff", "public", "final"])
        self.assertEqual(rows[1]["input_tokens"], 9)
        self.assertEqual({k: sum(r[k] for r in rows) for k in terminal}, terminal)
        self.assertNotIn("private", json.dumps(rows))

    def test_two_commands_in_one_model_response_share_one_counter(self):
        total = count(55, 6, 8)
        rows = delegate.stages([done("CommandExecution"), done("CommandExecution"), mark(1, total)], total)
        self.assertEqual([row["stage"] for row in rows], ["diff+public"])

    def test_unavailable_or_invalid_observation_cannot_supply_usage(self):
        total = count(15, 6, 8)
        for events in ([], [mark(1, count(7, 2, 1))],
                       [mark(1, count(4, 1, 5)), mark(2, total)],
                       [mark(1, count(9, 1, 0)), mark(2, count(8, 2, 0)), mark(3, total)],
                       [mark(1, count(8, True, 1)), mark(2, total)],
                       [mark(2, count(8, 2, 1)), mark(1, total)]):
            self.assertIsNone(delegate.stages(events, total))


class Delivery(unittest.TestCase):
    def test_patch_in_nested_directory_leaves_outer_worktree_alone(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            copy = root / "copy"
            copy.mkdir()
            (root / "units.py").write_text("outside\n")
            patch = root / "delivery.patch"
            patch.write_text("--- a/units.py\n+++ b/units.py\n@@ -1 +1 @@\n-old\n+new\n")
            target = copy / "units.py"
            target.write_text("old\n")
            project_git.project.apply(copy, patch)
            self.assertEqual(target.read_text(), "new\n")
            project_git.project.apply(copy, patch, reverse=True)
            self.assertEqual(target.read_text(), "old\n")
            self.assertEqual((root / "units.py").read_text(), "outside\n")
