"""The host captures one real Rack session and one Bridge invocation in a private run."""
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import codex_actor as codex
from codex_actor import need, Rejected

VENDOR = HERE.parents[1] / "releases/0.3.4/vendor"
BRIDGE = VENDOR / "bridge/mcp-server"
RACK = VENDOR / "rack/bin/agent-rack.js"
NODE = "/opt/homebrew/bin/node"
PY = codex.PYTHON


def put(path, record):
    with path.open("x") as stream:
        json.dump(record, stream)


def load(path):
    return codex.parse_json(path.read_bytes())


def lines(path):
    return [codex.parse_json(line) for line in path.read_bytes().splitlines()]


def nanos(iso):
    return int(datetime.fromisoformat(iso).timestamp() * 1000) * 1_000_000


def leader(run, argv):
    repo = run / "repo"
    home = Path(os.environ["HOME"])
    need(home.parent.parent == run and home.name == "leader" and Path.cwd() == repo, "leader_home")
    need(argv[:-1] == ["exec", "--json", "--skip-git-repo-check", "--sandbox", "read-only"],
         "rack_policy")
    need(os.environ["CODEX_HOME"] == str(home / ".codex"), "leader_profile")
    need(argv[-1] == load(home.parent / "input.json")["task"], "rack_prompt")
    # The same named read-only policy tested by probe also limits reads outside the repository.
    args = [codex.CODEX, "exec", "--json", "--no-subagents", "--no-read-memories", "--ignore-rules",
            "--skip-git-repo-check", argv[-1]]
    start = time.time_ns()
    events = []
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        for raw in child.stdout:
            events.append((time.time_ns(), codex.parse_json(raw)))
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
    end = time.time_ns()
    need(child.returncode == 0, "leader_exit")
    mcp = [e for at, e in events if e.get("item", {}).get("type") == "mcp_tool_call"]
    clean = [(at, e) for at, e in events if e.get("item", {}).get("type") != "mcp_tool_call"]
    turn = codex.audit_turn(clean, home)
    put(home.parent / "usage.json", turn)
    need(all(e["item"].get("server") == "workbuddy_bridge" for e in mcp), "other_mcp")
    diff = subprocess.check_output(["git", "diff", "--", "units.py"], cwd=repo)
    need(diff.startswith(b"diff --git a/units.py b/units.py\n"), "no_diff")
    commands = [("diff", codex.DIFF, diff), ("public", codex.TEST, b"SL324_PUBLIC_OK\n")]
    evidence = codex.audit_commands(clean, commands)
    put(home.parent / "leader.json", dict(**turn, started_ns=start, ended_ns=end,
        pid=child.pid, evidence=evidence, diff_ok=True, public_ok=True, exit=child.returncode))


def wrapper(path, script, run, role, variables):
    text = f"#!{PY} -IB\nimport os,sys\nos.environ.update({variables!r})\n"
    text += f"os.execv({PY!r}, [{PY!r}, '-IB', {str(script)!r}, {str(run)!r}, {role!r}, *sys.argv[1:]])\n"
    with path.open("x") as out:
        out.write(text)
    path.chmod(0o500)


def setup(run, temp, permit):
    repo = run / "repo"
    home = temp / "leader"
    home.mkdir()
    env = codex.configure(home, repo)
    checks = codex.probe(repo, env)
    need(checks["exit"] == 0, "leader_probe")
    ch = home / ".codex"
    server = temp / "server"
    server.mkdir()
    bindir = temp / "bin"
    bindir.mkdir()
    variables = {"BUDDY_" + key.upper(): str(permit[key]) for key in ("call_id","operation_id","epoch")}
    wrapper(bindir / "codebuddy", HERE / "buddy.py", run, "worker", variables)
    wrapper(bindir / "codex", Path(__file__).resolve(), run, "leader", {})
    server_env = dict(HOME=str(server), TMPDIR=str(server) + "/", PATH="/opt/homebrew/bin:/usr/bin:/bin",
                      LANG="en_US.UTF-8", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    bridge_env = dict(server_env, WORKBUDDY_CLI_MODEL="deepseek-v4.1-flash", WORKBUDDY_ALLOWED_ROOTS=str(repo),
                      WORKBUDDY_AUDIT_PATH=str(temp / "bridge.jsonl"),
                      WORKBUDDY_TASK_DB_PATH=str(temp / "bridge.sqlite3"),
                      WORKBUDDY_APPROVAL_KEY_PATH=str(temp / "approval.key"))
    bridge_env["PATH"] = str(bindir) + ":/usr/bin:/bin"
    cfg = f"""
[mcp_servers.workbuddy_bridge]
required = true
startup_timeout_sec = 25
tool_timeout_sec = 160
enabled_tools = ["workbuddy_execute"]
command = "{NODE}"
args = ["{BRIDGE}/dist/src/server.js"]
cwd = "{BRIDGE}"
[mcp_servers.workbuddy_bridge.env]
"""
    cfg += "".join(k + " = " + json.dumps(v) + "\n" for k, v in bridge_env.items())
    cfg += '\n[mcp_servers.workbuddy_bridge.tools.workbuddy_execute]\napproval_mode = "approve"\n'
    with (ch / "config.toml").open("a") as out:
        out.write(cfg)
    (ch / "auth.json").symlink_to(codex.AUTH)
    rack = dict(transport="stdio", enableSseSidecar=False, allowedWorkspaces=[str(repo)],
        agents={"codex": dict(name="Superloop B", command=str(bindir / "codex"),
            args=["exec","--json","--skip-git-repo-check"], env=env, inheritEnv=[], transport="codex_exec_json")},
        security=dict(executionPolicy="read-only", sanitizeEnv=True, maxConcurrentSessions=1,
                      defaultTimeoutSeconds=335, sessionRetentionMinutes=10, maxRetainedSessions=2,
                      maxSessionOutputBytes=1_000_000, requireSseAuth=True))
    put(temp / "rack.json", rack)
    put(temp / "server.json", dict(command=NODE, args=[str(RACK), "start", "--config", str(temp / "rack.json")],
                                  cwd=str(repo), env=server_env))
    label = "sl324-" + run.name.lower()
    prompt = f"""You are a read-only Codex lead on a synthetic Python project in {repo}.
Exactly one delegation and two subsequent commands are required. Do not implement or edit
anything yourself. No other calls, shell, web or file inspection. First delegate exactly once
to workbuddy_bridge.workbuddy_execute with absolute cwd {repo}, task_label {label},
max_turns 10, timeout_seconds 130, scope allowed_paths ["units.py"], max_changed_files 1,
max_changed_bytes 8192 and require_git_worktree true.
Tell CodeBuddy to read units.py and edit only that existing file in place using Edit.
The existing function packed_units(items) must sum integers after clamping each individually
to [0,12], without mutating the input. Preserve its unannotated declaration. Use exactly one
return expression with sum, min, max and a generator. No extra functions, imports, comments,
API changes, tests, commits, network or shell commands by CodeBuddy. Do not supply the code.
Wait for the tool to complete. If it fails stop. After success, review the actual change yourself:
run exactly `{codex.DIFF}`, then after that completes run exactly `{codex.TEST}` in a separate
command. Only when the diff is correct and the public check passes reply SL324_OK and the printed marker.
"""
    put(temp / "input.json", dict(task=prompt, policy="read-only", repo=str(repo)))
    return server_env, label


def delegate(run, temp):
    permit = load(run / "vault/permit.json")
    need(permit["mode"] == "B" and permit["job_id"] == run.name, "wrong_binding")
    env, label = setup(run,temp,permit)
    process = subprocess.run([NODE, HERE / "relay.mjs"], cwd=temp, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=365)
    activity = lines(temp / "activity.jsonl")
    start, end = activity[0], activity[-1]
    need(start["stage"] == "STARTED" and start["policy"] == "read-only", "rack_start")
    need(process.returncode == 0 and end["stage"] == "EXIT" and end["status"] == "completed"
         and end["exit"] == 0, "rack_exit")
    leader = load(temp / "leader.json")
    if load(temp / "input.json").get("review_protocol") == "host-v1":
        accepted = leader["review"]["accepted"]
        need(type(accepted) is bool and end["ack"] is accepted
             and end.get("rejected", False) is (not accepted), "rack_exit")
    else:
        need(end["ack"] is True, "rack_exit")
    calls = [r for r in lines(temp / "bridge.jsonl") if r["operation"] == "execute"]
    need(len(calls) == 1, "bridge_count")
    b = calls[0]
    need(b["outcome"] == "completed" and b["cwd"] == str(run / "repo")
         and b["task_label"] == label and b["changed_files"] == 1 and b["invocation_id"], "bridge_binding")
    writer = load(run / "vault/written.json")
    before, after = nanos(b["started_at"]), nanos(b["completed_at"])
    need(leader["started_ns"] <= before <= writer["started_ns"] < writer["ended_ns"]
         <= after + 1_000_000 and after <= leader["evidence"][0]["started_ns"], "role_order")
    bridge = dict(started_ns=before, ended_ns=after, invocation_id=b["invocation_id"], task_label=label,
                  outcome=b["outcome"], changed_files=b["changed_files"])
    return dict(**leader, role="delegate", session=start["sessionId"], ack=end["ack"], bridge=bridge,
                writer=writer, files=permit["files"])


def main():
    os.umask(0o077)
    run = Path(sys.argv[1]).absolute()
    need(run.parent == codex.ROOT and run.resolve()==run and (run / "repo").resolve()==run / "repo", "run_path")
    if sys.argv[2] == "leader":
        leader(run, sys.argv[3:])
        return
    need(sys.argv[2:] == ["delegate"], "action")
    with tempfile.TemporaryDirectory(dir=run, prefix="rack-") as work:
        temp = Path(work)
        try:
            result = delegate(run,temp)
        except Exception:
            for name in ["activity.jsonl","bridge.jsonl","leader-error.json","usage.json","leader.json"]:
                if (temp / name).is_file():
                    (run / "vault" / name).write_bytes((temp / name).read_bytes())
            raise
        print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Rejected) else type(exc).__name__
        if sys.argv[2] == "leader":
            put(Path(os.environ["HOME"]).parent / "leader-error.json", {"error":reason})
        print(reason, file=sys.stderr)
        sys.exit(1)
