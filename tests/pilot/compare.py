import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from statistics import median


PROJECTS = ("pure", "database", "modules", "multi", "web")
KEYS = ("input_tokens", "output_tokens", "cached_input_tokens")


def require(valid, reason):
    if not valid:
        raise ValueError(reason)


def stages(lead):
    usage = lead["usage"]
    records = lead["leader_stages"]
    require(records and set(usage) == set(KEYS), "missing stage usage")
    at = lead["started_ns"] - 1_000_000
    for row in records:
        require(set(row) == {*KEYS, "at_ns", "stage"}
                and all(type(row[k]) is int and row[k] >= 0 for k in KEYS)
                and row["cached_input_tokens"] <= row["input_tokens"]
                and at <= row["at_ns"] <= lead["ended_ns"], "invalid stage")
        at = row["at_ns"]

    def actions(rows):
        return [label for row in rows for label in row["stage"].split("+")
                if label not in ("discovery", "other")]

    def total(rows):
        return {k: sum(row[k] for row in rows) for k in KEYS}

    if {"dispatch", "review", "dispatch_stage_count"} & lead.keys():
        split = lead.get("dispatch_stage_count")
        require(type(split) is int and 0 < split < len(records), "missing dispatch boundary")
        sent, review = records[:split], records[split:]
        require(actions(sent) in (["delegate"], ["delegate", "final"]), "dispatch stages")
        if "material" in lead["review"]:
            material = lead["review"]["material"]
            checks = lead["evidence"]
            require(material["version"] == 1
                    and [(c["owner"], c["kind"], c["exit"]) for c in checks]
                    == [("host", "diff", 0), ("host", "public", 0)]
                    and material["diff_ref"] == checks[0]["output_sha256"]
                    and sent[-1]["at_ns"] <= lead["wake_ns"] <= checks[0]["started_ns"]
                    <= checks[0]["ended_ns"] <= checks[1]["started_ns"] <= checks[1]["ended_ns"]
                    <= lead["review"]["started_ns"]
                    and lead["review"]["started_ns"] // 1_000_000 <= review[0]["at_ns"] // 1_000_000
                    and review[-1]["at_ns"] <= lead["review"]["ended_ns"]
                    and actions(review) == ["final"]
                    and not any("discovery" in row["stage"] for row in review), "host review")
        else:
            require(actions(review) == ["diff", "public", "final"], "stage order")
        require(total(sent) == lead.get("dispatch", {}).get("usage")
                and total(review) == lead.get("review", {}).get("usage"), "turn total")
    else:
        require(actions(records) == ["delegate", "diff", "public", "final"], "stage order")
    require(total(records) == usage, "stage total")
    return records


def writer_sample(files, part, call, record):
    prefix = f"runs/{part['run']}/vault/"
    writer = call["result"]["writer"]
    meter = json.loads(files[prefix + "buddy-meter.json"])
    usage = writer["usage"]
    role = part["roles"]["author"]
    require(writer == json.loads(files[prefix + "written.json"])
            and writer["writer_closed"] is True and writer["writer_verified"] is True
            and writer["call_id"] == meter["call_id"] == call["call_id"]
            and writer["operation_id"] == call["operation_id"]
            and writer["model"] == writer["requested_model"] == "deepseek-v4.1-flash"
            and meter["state"] == "final" and meter["counts"]["result"] == 1
            and meter["usage"] == usage == dict(input_tokens=role["input"], output_tokens=role["output"],
                cache_creation_input_tokens=role["cache_create"], cache_read_input_tokens=role["cache_read"])
            and role["tokens"] == role["input"] + role["output"]
            and role["us"] == writer["ended_ns"] // 1000 - writer["started_ns"] // 1000,
            "author terminal")
    messages = [e for e in meter["observations"] if e["type"] == "assistant"]
    inputs = [e["usage"]["input_tokens"] for e in messages]
    require(inputs and inputs == part["writer_messages"] and part["writer_sum_matches"] is True
            and part["writer_duplicate"] == meter["counts"]["duplicate"] == 0
            and len({e["message_id_sha256"] for e in messages}) == len(messages)
            and all(sum(e["usage"][k] for e in messages) == v for k, v in usage.items()),
            "author messages")
    tools = sorted((c["tool"], c["sha256"]) for c in record["observations"] if "tool" in c)
    return dict(task=writer["prompt_sha256"], policy=writer["policy_ref"], tools=tools,
                prompt=writer.get("system_prompt_sha256"), inputs=inputs, role=role)


def backup(root, window):
    return root / "windows" / window / "backup"


def measured(root, current, authors=None, source=backup):
    data = json.loads((root / "assessment.json").read_bytes())
    expected = [(i + 1, p, m) for i in range(5) for p in PROJECTS[i:] + PROJECTS[:i]
                for m in ("AB" if i % 2 == 0 else "BA")]
    jobs = data["jobs"]
    require([(j["round"], j["project"], j["mode"]) for j in jobs] == expected, "matrix")
    require(len({j["receipt"] for j in jobs}) == 50 and not data["pending"]
            and sum(j["tokens"] for j in jobs) == data["tokens"], "incomplete receipts or usage")
    samples = {}
    models = Counter()
    observations = defaultdict(list)
    for job in jobs:
        mode = job["mode"]
        run = job["run"]
        parts = job["parts"]
        require(job["receipt"] == "OK-" + run and job["elapsed_ns"] > 0
                and len(parts) == (2 if job["project"] == "multi" else 1)
                and sum(p["total_tokens"] for p in parts) == job["tokens"] > 0, run)
        for part in parts:
            models.update(part["models"])
        lead = [p["roles"]["lead" if mode == "B" else "review"] for p in parts]
        writers = [p["roles"]["author"] for p in parts]
        if current and mode == "B":
            path = source(root, run.split("-")[0]) / "runs" / run / "evidence.json"
            files = json.loads(path.read_bytes())["files"]
            for index, (part, role) in enumerate(zip(parts, lead, strict=True)):
                record = json.loads(files[f"runs/{part['run']}/evidence.json"])
                call, = (c for c in record["observations"] if c.get("action") == "delegate")
                require(call["result"]["usage"] == dict(zip(KEYS, (
                    role["input"], role["output"], role["cache_read"]))), "role totals")
                for row in stages(call["result"]):
                    observations[row["stage"]].append(row)
                if authors is not None:
                    authors[job["round"], job["project"], index] = writer_sample(files, part, call, record)
        samples[job["round"], job["project"], mode] = dict(
            seconds=job["elapsed_ns"] / 1e9, tokens=job["tokens"],
            author_seconds=sum(r["us"] for r in writers) / 1e6,
            author_input=sum(r["input"] for r in writers),
            author_output=sum(r["output"] for r in writers),
            author_tokens=sum(r["tokens"] for r in writers),
            author_cache_read=sum(r["cache_read"] for r in writers),
            gaps=sum(sum(p["gaps_us"]) for p in parts) / 1e6,
            lead_or_review_s=sum(r["us"] for r in lead) / 1e6,
            lead_or_review_input=sum(r["input"] for r in lead),
            lead_or_review_uncached=sum(r["input"] - r["cache_read"] for r in lead))
    return samples, models, {k: dict(n=len(v), **{key: sum(r[key] for r in v) for key in KEYS})
                             for k, v in observations.items()}


def distribution(values):
    return dict(median=median(values), low=min(values), high=max(values), total=sum(values),
                n=len(values), negative=sum(v < 0 for v in values))


def clock_bounds(begin, end, submitted_us, finished_us):
    start = end["start_ns"]
    stop = start + end["elapsed_ns"]
    require(begin["mono_ns"] <= start < stop <= end["mono_ns"], "monotonic interval")
    first = begin["wall_ns"] + (start - begin["mono_ns"])
    last = end["wall_ns"] - (end["mono_ns"] - stop)
    require(first // 1000 <= submitted_us <= finished_us <= last // 1000, "queue interval")
    return (last - first - end["elapsed_ns"]) / 1e6


def check_clocks(root, source=backup):
    events = [json.loads(line) for line in (root / "events.jsonl").read_bytes().splitlines()]
    jobs = json.loads((root / "assessment.json").read_bytes())["jobs"]
    pairs = [(a, b) for a, b in zip(events, events[1:]) if b["kind"] == "pass"]
    drifts = []
    for job, (begin, end) in zip(jobs, pairs, strict=True):
        require(begin["kind"] == "begin" and begin["run"] == end["run"] == job["run"]
                and job["elapsed_ns"] == end["elapsed_ns"], "timing identity")
        window, name, *_ = job["run"].split("-")
        db = source(root, window) / "queue.sqlite3"
        with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as queue:
            seq = end["seq"]
            (request, submitted, detail), (finish, finished, snapshot) = queue.execute(
                "SELECT kind,ts,CASE WHEN kind='request' THEN detail ELSE snapshot END "
                "FROM events WHERE seq IN (?,?) ORDER BY seq", (seq - 5, seq))
            require(request == "request" and finish == "finish" and json.loads(detail)["id"] == end["request"]
                    and json.loads(snapshot)["jobs"][name]["receipt"] == job["receipt"], "queue events")
        drifts.append(clock_bounds(begin, end, submitted, finished))
    return distribution(drifts)


def compare_writers(before, after):
    require(len(before) == 30 and before.keys() == after.keys(), "author sample keys")
    adapter = ("extensions/pilot/author.py", "56fc18e4212d0e760453e19ae383f22891d05418a36533e8a584a3e5982e939e")
    prompt = "1c3595024e04e656b80d85e42c6355197a2b061b2ddeda2d42b5e88336622aa1"
    for key, old in before.items():
        new = after[key]
        require(old["task"] == new["task"] and old["policy"] == new["policy"]
                and len(dict(old["tools"])) == len(old["tools"]) == 20
                and new["tools"] == sorted([*old["tools"], adapter])
                and old["prompt"] is None and new["prompt"] == prompt, "author conditions")

    def batch(records):
        by_message = defaultdict(list)
        for row in records.values():
            for i, count in enumerate(row["inputs"], 1):
                by_message[i].append(count)
        return dict(inputs={k: distribution(v) for k, v in by_message.items()},
                    **{k: distribution([r["role"][k] for r in records.values()])
                       for k in ("input", "output", "cache_read", "tokens", "us")})

    return dict(before=batch(before), after=batch(after),
                change={k: distribution([after[i]["role"][k] - before[i]["role"][k] for i in before])
                        for k in ("input", "tokens", "us")})


def compare(before, after):
    require(before.keys() == after.keys(), "different samples")
    result = {}
    for metric in next(iter(before.values())):
        series = defaultdict(list)
        for n, project, mode in before:
            if mode != "A":
                continue
            for label, sample in (("before", before), ("after", after)):
                a, b = (sample[n, project, m][metric] for m in "AB")
                for pair, value in (("A", a), ("B", b), ("B-A", b-a)):
                    series[label, pair].append(value)
            for pair in ("A", "B", "B-A"):
                series["change", pair].append(series["after", pair][-1] - series["before", pair][-1])
        result[metric] = {label: {pair: distribution(series[label, pair]) for pair in ("A", "B", "B-A")}
                          for label in ("before", "after", "change")}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--check-author", action="store_true", help="verify +2 to +3 CodeBuddy evidence")
    args = parser.parse_args()
    baseline, candidate = ({}, {}) if args.check_author else (None, None)
    old, old_models, _ = measured(args.baseline, args.check_author, baseline)
    new, models, by_stage = measured(args.candidate, True, candidate)
    require(models == old_models, "model mix changed")
    result = dict(metrics=compare(old, new), stages=by_stage, models=models)
    if args.check_author:
        result["writers"] = compare_writers(baseline, candidate)
        result["clock_drift_ms"] = dict(before=check_clocks(args.baseline), after=check_clocks(args.candidate))
    print(json.dumps(result, indent=2))
