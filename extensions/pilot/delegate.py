from importlib import import_module
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
variant = import_module("phase3-24d.variant")
rack = import_module("phase3-24c.delegate")
setup_rack = rack.setup
delegate_rack = rack.delegate


def setup(run, temp, permit):
    step = variant.load_step(run)
    rack.need(not step.trial, "trial_requires_A")
    env, label = setup_rack(run, temp, permit)
    spec = temp / "task.json"
    rack.put(spec, dict(
        cwd=str(run / "repo"), task_label=label, max_turns=10, timeout_seconds=130,
        scope=dict(allowed_paths=["units.py"], max_changed_files=1, max_changed_bytes=8192,
                   require_git_worktree=True),
        prompt=f"Read units.py, then use Edit once on that file only. In packed_units(items) "
               f"sum the integers after clamping each to [0,{step.limit}]. Preserve the "
               "unannotated signature. Only one return expression with sum, min, max and a "
               "generator. Do not change inputs. No shell, tests, imports, comments, commits, "
               "network, or other files. Finish immediately after editing."))
    config = temp / "leader/.codex/config.toml"
    text = config.read_text()
    command = json.dumps([str(rack.BRIDGE / "dist/src/server.js")])
    rack.need(text.count(command) == 1, "bridge_config")
    text = text.replace(command, json.dumps([str(HERE / "bridge.mjs"), str(spec)]))
    config.write_text(text + "\n[features]\napps = false\nplugins = false\nmodel_catalog_in_context = false\n")
    path = temp / "input.json"
    payload = rack.load(path)
    payload["task"] = f"""Read-only lead. Only these three actions, in order, waiting for each to succeed.
1. Call workbuddy_bridge.workbuddy_execute once with {{"task_label":"{label}"}}.
2. Run exactly `{rack.codex.DIFF}`. Review packed_units(items): preserve signature and input,
sum each integer clamped to [0,{step.limit}] with one sum/min/max generator return. No other changes.
3. Separately run exactly `{rack.codex.TEST}`.
No edits or other tools. Stop on failure. Only if correct reply SL324_OK and the printed marker."""
    path.write_text(json.dumps(payload))
    return env, label


def stages(records, terminal):
    result = []
    previous = dict.fromkeys(terminal, 0)
    actions = []
    commands = iter(("diff", "public"))
    for record in records:
        data = record["payload"]
        kind = data.get("type")
        if record["type"] == "response_item" and kind in ("tool_search_call", "custom_tool_call", "function_call"):
            if kind == "tool_search_call" or "search" in data.get("name", "") or "ALL_TOOLS" in data.get("input", ""):
                actions.append("discovery")
        if record["type"] != "event_msg":
            continue
        if kind == "item_completed":
            item = data["item"]
            if item["type"] == "McpToolCall" and item["tool"] == "workbuddy_execute":
                actions.append("delegate")
            elif item["type"] == "CommandExecution":
                actions.append(next(commands, "other"))
            elif item["type"] == "AgentMessage" and item.get("phase") == "final_answer":
                actions.append("final")
        if kind != "token_count" or not data.get("info"):
            continue
        counts = data["info"]["total_token_usage"]
        if any(type(counts[k]) is not int or not previous[k] <= counts[k] <= terminal[k] for k in previous):
            return None
        change = {k: counts[k] - previous[k] for k in previous}
        if not any(change.values()):
            continue
        if change["cached_input_tokens"] > change["input_tokens"]:
            return None
        at = rack.nanos(record["timestamp"])
        if result and at < result[-1]["at_ns"]:
            return None
        result.append(dict(stage="+".join(actions) or "other", at_ns=at, **change))
        previous = {k: counts[k] for k in previous}
        actions.clear()
    if previous != terminal or not result:
        return None
    return result


def delegate(run, temp):
    result = delegate_rack(run, temp)
    try:
        session, = (temp / "leader/.codex/sessions").rglob("*.jsonl")
        with session.open() as stream:
            usage = stages((json.loads(line) for line in stream), result["usage"])
    except (OSError, KeyError, TypeError, ValueError, AttributeError, OverflowError):
        usage = None
    return dict(result, leader_stages=usage)


if __name__ == "__main__":
    rack.setup = setup
    rack.delegate = delegate
    try:
        rack.main()
    except Exception as exc:
        print(str(exc) if isinstance(exc, rack.Rejected) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
