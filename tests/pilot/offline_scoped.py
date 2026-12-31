"""Real Rack, MCP and Bridge transports. Both model CLIs are local fixtures."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot/scoped"))
sys.path.insert(0, str(ROOT / "tests/pilot"))
import dispatch as d
from compare import stages

rack = d.rack


def cli():
    home = Path(os.environ["CODEX_HOME"])
    config = tomllib.loads((home / "config.toml").read_text())
    sender = "mcp_servers" in config
    thread = ("1" if sender else "2") * 36
    logs = home / "sessions"
    logs.mkdir()
    (logs / "test.jsonl").write_text(
        json.dumps(dict(type="session_meta", payload=dict(id=thread))) + "\n" +
        json.dumps(dict(type="turn_context", payload=dict(model="offline"))) + "\n")

    def emit(kind, **fields):
        print(json.dumps(dict(type=kind, **fields)), flush=True)

    emit("thread.started", thread_id=thread)
    emit("turn.started")
    if sender:
        assert not list(Path.cwd().iterdir())
        server = config["mcp_servers"]["workbuddy_bridge"]
        args = server["args"]
        assert args[-1] in sys.argv[-1]
        with subprocess.Popen([server["command"], *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as process:
            def rpc(method, params, number=None):
                request = dict(jsonrpc="2.0", method=method, params=params)
                if number:
                    request["id"] = number
                print(json.dumps(request), file=process.stdin, flush=True)
                if number:
                    return json.loads(process.stdout.readline())["result"]
            rpc("initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                   clientInfo=dict(name="offline", version="1")), 1)
            rpc("notifications/initialized", {})
            result = rpc("tools/call", dict(name="workbuddy_execute", arguments=dict(task_label=args[-1])), 2)
            assert result["structuredContent"] == dict(task_id=args[-1], status="accepted")
            process.stdin.close()
        emit("item.completed", item=dict(type="mcp_tool_call", server="workbuddy_bridge",
                                         tool="workbuddy_execute", status="completed", result=result))
        items = [dict(type="McpToolCall", tool="workbuddy_execute")]
    else:
        assert "Candidate ready" in sys.argv[-1] and "task_label" not in sys.argv[-1]
        for number, cmd in enumerate((d.codex.DIFF, d.codex.TEST)):
            item = dict(id=str(number), type="command_execution", command=cmd)
            emit("item.started", item=item)
            output = subprocess.check_output(cmd.split(), text=True)
            emit("item.completed", item=dict(item, status="completed", exit_code=0, aggregated_output=output))
        emit("item.completed", item=dict(id="last", type="agent_message", text="SL324_OK SL324_PUBLIC_OK"))
        items = [dict(type="CommandExecution")] * 2
    items.append(dict(type="AgentMessage", phase="final_answer"))
    usage = dict(input_tokens=8, output_tokens=2, cached_input_tokens=1)
    with (logs / "test.jsonl").open("a") as out:
        for item in items:
            print(json.dumps(dict(type="event_msg", payload=dict(type="item_completed", item=item))), file=out)
        print(json.dumps(dict(type="event_msg", timestamp=datetime.now(timezone.utc).isoformat(),
                              payload=dict(type="token_count", info=dict(total_token_usage=usage)))), file=out)
    emit("turn.completed", usage=usage)


def editor(run):
    if sys.argv[-1] == "--version":
        return print("2.100.0")
    if sys.argv[-1] == "--help":
        return print(" ".join(d.buddy.BRIDGE_FLAGS))
    assert sys.argv[1] == "--print" and Path.cwd() == run / "repo"
    grant = d.buddy.Grant(run)
    grant.consume(grant.refs)
    start = time.time_ns()
    with subprocess.Popen(["/usr/bin/true"], start_new_session=True) as child:
        child.wait()
    data = b"def packed_units(items):\n    return sum(min(9, max(0, n)) for n in items)\n"
    Path("units.py").write_bytes(data)
    grant.finish(dict(started_ns=start, ended_ns=time.time_ns(), pgid=child.pid, exit=0,
                      writer_verified=True, writer_closed=True, usage=dict(input_tokens=7, output_tokens=2)),
                 d.buddy.digest(data))
    print(json.dumps(dict(result="private author text")))


def launch(run, role):
    sys.modules["grant"].ROOT = d.codex.ROOT = d.delegate.variant.checker.ROOT = run.parent
    if role == "leader":
        d.codex.CODEX = str(run / "fake-codex")
        d.leader(run, sys.argv[1:])
    elif role == "worker":
        editor(run)
    else:
        cli()


def exercise(run):
    repo, vault, temp = run / "repo", run / "vault", run / "rack"
    for folder in (repo, vault, temp):
        folder.mkdir()
    (repo / "units.py").write_text("def packed_units(items):\n    return 0\n")
    (repo / "check.py").write_text("print('SL324_PUBLIC_OK')\n")
    for args in (["init", "-q"], ["add", "units.py", "check.py"],
                 ["-c", "user.name=fixture", "-c", "user.email=fixture@localhost", "commit", "-qm", "initial"]):
        subprocess.run(["/usr/bin/git", *args], cwd=repo, check=True, stderr=subprocess.PIPE,
                       env=dict(HOME=str(temp), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"))
    rack.put(vault / "contract.json", {})
    rack.put(vault / "step.json", dict(limit=9, delay=0, attempt=1, challenge=False, text="private"))
    permit = dict(job_id=run.name, step_id="1", attempt_id="1", operation_id="op", call_id="call",
                  mode="B", files=["units.py"], epoch=1, expires=time.time()+120,
                  contract_ref=d.buddy.digest((vault / "contract.json").read_bytes()))
    for name, prefix in (("units.py", ""), ("check.py", "public_")):
        p = repo / name
        permit["public_ref" if prefix else "baseline_ref"] = d.buddy.digest(p.read_bytes())
        for key in ("dev", "ino", "mtime_ns", "ctime_ns"):
            permit[prefix+key] = getattr(p.stat(), "st_"+key)
    permit["baseline_mtime_ns"] = permit.pop("mtime_ns")
    rack.put(vault / "permit.json", permit)

    def wrapper(path, script, root, role, variables):
        path.write_text(f"#!{sys.executable} -IBS\nimport runpy,sys\n"
                        f"sys.stderr=open({str(run/'error.log')!r},'a')\n"
                        f"m=runpy.run_path({str(Path(__file__).resolve())!r})\n"
                        f"m['launch'](m['Path']({str(run)!r}), {role!r})\n")
        path.chmod(0o700)

    wrapper(run / "fake-codex", None, run, "cli", {})
    with (patch.object(d.delegate.variant.checker, "ROOT", run.parent),
          patch.multiple(d.codex, AUTH=run / "unused", probe=lambda *_: {"exit": 0}),
          patch.multiple(rack, setup=d.setup, wrapper=wrapper)):
        result = d.dispatch(run, temp)
    assert result["usage"] == dict(input_tokens=16, output_tokens=4, cached_input_tokens=2)
    assert [row["stage"] for row in stages(result)] == ["delegate+final", "diff+public+final"]
    assert result["dispatch"]["thread"] != result["review"]["thread"]
    assert result["started_ns"] <= result["claimed_ns"] <= result["writer"]["started_ns"]
    assert result["writer"]["ended_ns"] <= result["wake_ns"] <= result["evidence"][0]["started_ns"]
    assert "private author text" not in json.dumps(result)
    print("PASS: one accepted dispatch, one local writer, one isolated review. Both model CLIs are stubs.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="offline-scoped-") as name:
        exercise(Path(name).resolve())
