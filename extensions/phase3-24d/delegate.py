"""Keep the 3.24c Rack leader, Bridge, worker and permit unchanged."""
from importlib import import_module
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from variant import load_step

rack = import_module("phase3-24c.delegate")
setup_rack = rack.setup


def setup(run, temp, permit):
    step = load_step(run)
    rack.need(not step.trial, "trial_requires_A")
    env, label = setup_rack(run, temp, permit)
    path = temp / "input.json"
    payload = rack.load(path)
    rack.need(payload["task"].count("[0,12]") == 1, "prompt_template")
    args = dict(cwd=str(run / "repo"), task_label=label, max_turns=10, timeout_seconds=130,
                scope=dict(allowed_paths=["units.py"], max_changed_files=1, max_changed_bytes=8192,
                           require_git_worktree=True),
                prompt=f"Read units.py, then use Edit once on that file only. In packed_units(items) "
                       f"sum the integers after clamping each to [0,{step.limit}]. Preserve the "
                       "unannotated signature. Only one return expression with sum, min, max and a "
                       "generator. Do not change inputs. No shell, tests, imports, comments, commits, "
                       "network, or other files. Finish immediately after editing.")
    review = payload["task"].split("Wait for the tool to complete.")
    rack.need(len(review) == 2, "review_template")
    payload["task"] = (
        "You are the read-only Codex lead on this synthetic test. The user authorized one scoped "
        "delegation. Call workbuddy_bridge.workbuddy_execute exactly once with this complete JSON "
        "object. Preserve case in the absolute path and all keys and values. No extra arguments. "
        "Do not edit files yourself or use other tools beyond the two required review commands.\n"
        + json.dumps(args) + "\nWait for the tool to complete." + review[1])
    path.write_text(json.dumps(payload))
    return env, label


if __name__ == "__main__":
    rack.setup = setup
    try:
        rack.main()
    except Exception as exc:
        print(str(exc) if isinstance(exc, rack.Rejected) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
