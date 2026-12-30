import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import check_clocks, compare, distribution, measured, require

ADAPTER = "extensions/pilot/scope_actor.py"
EDITOR = "extensions/pilot/editor.py"
ORIGINAL_PROMPT = "1c3595024e04e656b80d85e42c6355197a2b061b2ddeda2d42b5e88336622aa1"
REVISED_PROMPT = "dd42bbfe646f0a364ff3e5608cbc3f9e9a883faa3dd8cdb63017e85cf2df70d3"


def read(path):
    return json.loads(path.read_bytes())


def verify_editor(record):
    call, = [row for row in record["observations"] if row.get("action") == "delegate"]
    tools = call["result"]["writer"].get("tools_used")
    require(tools == [dict(tool=name, target="relative", outcome="ok") for name in ("Read", "Edit")],
            "expected successful relative Read then Edit")


def verify_order(old, new):
    previous = 0
    for index, (a, b) in enumerate(zip(old, new, strict=True)):
        key = ("round", "alias", "mode")
        require(all(a[k] == b[k] for k in key), "unpaired jobs")
        for event in ((b, a) if (index // 2) % 2 else (a, b)):
            start = event["start_ns"]
            require(previous <= start < start + event["elapsed_ns"] <= event["mono_ns"],
                    "overlap or wrong version order")
            previous = event["mono_ns"]


def verify_scope(call, role, thread):
    result = call["result"]
    evidence, = result["evidence"]
    usage = result["usage"]
    require(call["action"] == result["role"] == "scope" and call["adapter"] == "codex_actor"
            and result["thread"] == thread and result["files"] == ["units.py"]
            and result["model"] == "gpt-6.3-astra" and call["group_closed"] is True
            and call["exit"] == result["exit"] == evidence["exit"] == 0
            and evidence["kind"] == "read" and evidence["command"] == "cat *.py",
            "scope proposal")
    require(usage == dict(input_tokens=role["input"], output_tokens=role["output"],
                          cached_input_tokens=role["cache_read"])
            and 0 <= role["cache_read"] <= role["input"] and role["output"] > 0
            and role["input"] + role["output"] == role["tokens"] == call["actual"] <= call["reserved"]
            and role["us"] == call["ended_us"] - call["started_us"] > 0, "scope usage")
    return evidence["output_sha256"]


def proposals(record, part):
    rows = record["observations"]
    first, second = [row for row in rows if row.get("action") == "scope"]
    issued, = [row for row in rows if "issued" in row]
    write, = [row for row in rows if row.get("action") == "delegate"]
    require(first["result"]["thread"] and first["result"]["thread"] != second["result"]["thread"]
            and rows.index(first) < rows.index(second) < rows.index(issued) < rows.index(write)
            and issued["call"] == write["call_id"] and issued["issued"] == write["operation_id"]
            and issued["scope"] == ["units.py"] and issued["mode"] == "B"
            and first["ended_us"] <= second["started_us"] and second["ended_us"] <= write["started_us"],
            "permit order")
    digests = [verify_scope(call, part["roles"][name], thread)
               for call, name, thread in zip((first, second), ("scope1", "scope2"), part["threads"][:2], strict=True)]
    require(digests[0] == digests[1], "different public inputs")
    return digests[0]


def source(root, window):
    require(re.fullmatch(r"P[A-Za-z0-9]{10}", window), "window name")
    folder = root / "windows" / window
    sources = [p for p in (folder / "backup", folder / "quarantined") if p.is_dir()]
    require(len(sources) == 1, "ambiguous evidence")
    return sources[0]


def verify_window(folder, manifest):
    window = folder.parent.name
    book = read(folder / "status.json")["book"]
    require(read(folder.parent / "binding.json")["manifest"] == manifest, "window binding")
    pin = folder.parent / "pin.json"
    if folder.name == "backup":
        index = read(folder / "manifest.json")
        anchor = read(pin)
        files = {}
        for path in folder.rglob("*"):
            require(not path.is_symlink(), "backup link")
            if path.is_file() and path != folder / "manifest.json":
                files[str(path.relative_to(folder))] = sha256(path.read_bytes()).hexdigest()
        require(index["window"] == anchor["window"] == window and not book["frozen"]
                and anchor["receipts"] == len(book["jobs"]) and not anchor["unsettled"]
                and sha256((folder / "manifest.json").read_bytes()).hexdigest() == anchor["sha256"]
                and files == index["files"], "backup seal")
    else:
        require(book["frozen"] and not pin.exists() and not (folder / "manifest.json").exists()
                and any(not j["receipt"] for j in book["jobs"].values()), "quarantine status")
    return book["jobs"]


def collect(root, version, seen):
    data = read(root / "assessment.json")
    require(data["version"] == version, "release")
    require(all(re.fullmatch(r"P[A-Za-z0-9]{10}-J[0-9]{3}-S1-T1", j["run"])
                for j in data["jobs"]), "run name")
    authors = {}
    prior = len(seen)
    values, models, stages = measured(root, True, authors, source)
    events = [json.loads(line) for line in (root / "events.jsonl").read_bytes().splitlines()]
    windows = {}
    quarantined = []
    passed = [e for e in events if e["kind"] == "pass"]
    records = {}
    samples = []
    for job, event in zip(data["jobs"], passed, strict=True):
        key = (job["round"], job["project"], job["mode"])
        require(key == (event["round"], event["alias"], event["mode"])
                and job["run"] == event["run"] and job["tokens"] == event["tokens"], "dispatch")
        run = job["run"]
        window, name, *_ = run.split("-")
        folder = source(root, window)
        if window not in windows:
            windows[window] = verify_window(folder, data["manifest"])
        item = windows[window][name]
        require(item["receipt"] == job["receipt"] and item["tokens"] == job["tokens"]
                and item["state"]["success"], "receipt")
        if folder.name == "quarantined":
            quarantined.append(run)
        files = read(folder / "runs" / run / "evidence.json")["files"]
        for i, part in enumerate(job["parts"]):
            for thread in part["threads"]:
                require(thread and thread not in seen, "session reuse")
                seen.add(thread)
            record = json.loads(files[f"runs/{part['run']}/evidence.json"])
            tools = [(r["tool"], r["sha256"]) for r in record["observations"] if "tool" in r]
            require(len(tools) == len(dict(tools)), "duplicate tool")
            identity = dict(tools=dict(tools), models=part["models"])
            if job["mode"] == "B":
                writer = authors[*key[:2], i]
                if version == "0.3.27+4.1":
                    verify_editor(record)
                identity.update(read=proposals(record, part), task=writer["task"], policy=writer["policy"],
                                system=writer["prompt"])
                samples.append([part["roles"][k] for k in ("scope1", "scope2")])
            records[*key, i] = identity
    require(len(seen) - prior == 180 and len(samples) == 30 and len(records) == 60, "incomplete batch")
    totals = {name: {field: distribution([sum(row[i][field] for i in positions) for row in samples])
                     for field in ("input", "output", "cache_read", "tokens", "us")}
              for name, positions in (("scope1", [0]), ("scope2", [1]), ("both", [0, 1]))}
    return values, passed, records, dict(scopes=totals, models=models, stages=stages,
                                         unbacked_runs=quarantined, clock_ms=check_clocks(root, source))


def assess(baseline, candidate):
    seen = set()
    version = read(candidate / "assessment.json")["version"]
    require(version in ("0.3.27+4", "0.3.27+4.1"), "candidate release")
    old, a, before, left = collect(baseline, "0.3.27+3", seen)
    new, b, after, right = collect(candidate, version, seen)
    require(len(seen) == 360 and before.keys() == after.keys(), "different batches")
    verify_order(a, b)
    root = Path(__file__).resolve().parents[2]
    extra = [ADAPTER, EDITOR] if version == "0.3.27+4.1" else [ADAPTER]
    additions = {path: sha256((root / path).read_bytes()).hexdigest() for path in extra}
    for key, expected in before.items():
        if key[2] == "B":
            require(len(expected["tools"]) == 21 and not additions.keys() & expected["tools"].keys()
                    and expected["system"] == ORIGINAL_PROMPT, "baseline tools or prompt")
            expected["tools"].update(additions)
            if EDITOR in additions:
                expected["system"] = REVISED_PROMPT
        require(after[key] == expected, "changed task, tools, inputs, model or policy")
    return dict(before=left, after=right, paired=compare(old, new))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(assess(args.baseline, args.candidate), indent=2))
