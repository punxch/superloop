"""Extend isolated writer-fault replay to the four remaining registered profiles."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_recovery import ROOT, check_window, ledger, read, setup, snapshot, writer_fault

PROJECTS = ("multi", "database", "modules", "web")


def replay_binary():
    output = subprocess.check_output([
        "cargo", "test", "--offline", "--locked", "--release", "--no-run",
        "-p", "superloop-adapters", "--test", "pilot_multi_replay", "--message-format=json",
    ], cwd=ROOT, text=True)
    driver, = [Path(msg["executable"]) for msg in map(json.loads, output.splitlines())
               if msg.get("executable") and msg["target"]["name"] == "pilot_multi_replay"]
    return driver


def original_first(pin_path, mode):
    """Use the existing trusted window and its live component journal, never its second step."""
    pin = read(pin_path)
    area = pin_path.parent.parent
    w = pin["window"]
    assert w.isalnum() and pin_path.name == w + ".json" and pin_path.parent.name == "pins"
    backup = area / "backups" / w
    raw = (backup / "manifest.json").read_bytes()
    assert sha256(raw).hexdigest() == pin["sha256"] and not pin["unsettled"]
    manifest = json.loads(raw)
    assert manifest["window"] == w and manifest["seq"] == pin["seq"]
    matches = []
    for job, proof in manifest["proofs"].items():
        assert job.startswith(w + "-") and Path(job).name == job
        name = f"runs/{job}/evidence.json"
        body = (backup / name).read_bytes()
        assert sha256(body).hexdigest() == proof["evidence"] == manifest["files"][name]
        info = json.loads(body)
        if info.get("project") == "multi" and info["components"]["mode"] == mode:
            matches.append((job, info))
    job, info = matches[0]
    assert len(matches) == 1
    batch = info["components"]["batch"]
    first = info["components"]["components"]["returns.py"]
    assert batch.isalnum() and len(batch) == 11 and batch.startswith("C")
    run = f"{batch}-multi-S1-T1"
    assert first["run"] == run and first["status"] == "pass"
    old = area.parent / "phase3-24c" / run
    files = {}
    prefix = f"runs/{run}/"
    for name, text in info["files"].items():
        if name.startswith(prefix):
            key = name[len(prefix):]
            path = old / key
            assert path.resolve() == path and path.is_relative_to(old) and path.stat().st_nlink == 1
            assert path.read_bytes() == text.encode()
            files[key] = text.encode()
    journal = old / "vault/supervisor.sqlite3"
    assert journal.resolve() == journal and journal.stat().st_nlink == 1
    assert not any(journal.parent.glob("supervisor.sqlite3-*"))
    files["vault/supervisor.sqlite3"] = journal.read_bytes()
    evidence = json.loads(files["evidence.json"])
    assert evidence["state"]["mode"] == mode and evidence["job"] == run
    assert evidence["trial_receipts"] == [run] and not evidence["unsettled"]
    assert ledger(journal, "SELECT job FROM trial_receipt") == [(run,)]
    calls = ledger(journal, "SELECT call,actual,exit FROM calls ORDER BY rowid")
    assert all(amount is not None and exit_code == 0 for _, amount, exit_code in calls)
    assert [c[0] for c in calls] == [c for c in manifest["operations"][job] if c.startswith(run + "-")]
    assert sum(c[1] for c in calls) == first["tokens"]
    seed = dict(batch=batch, mode=mode, first=first)

    def copy_into(root):
        release = area.parents[1] / "releases/0.3.27+4.1/manifest.json"
        assert sha256(release.read_bytes()).hexdigest() == "cd6be83e759f3b28e76b46a2ffeb34713c2e058ddf7133c047b9861af0af851f"
        assert read(area / "windows" / w / "binding.json")["manifest"] == sha256(release.read_bytes()).hexdigest()
        for key, data in files.items():
            dest = root / "var/phase3-24c" / run / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as f:
                f.write(data)
            dest.chmod(0o400)
        with (root / "offline-first.json").open("x") as f:
            json.dump(seed, f)

    return copy_into, dict(seed, calls=calls, hashes={Path(k): sha256(v).hexdigest() for k, v in files.items()})


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--prior-pin", type=Path, required=True)
    parser.add_argument("--project", choices=PROJECTS, action="append")
    parser.add_argument("--mode", choices=["A", "B"], action="append")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Run without -O on the registered volume.")
    os.umask(0o077)
    projects = args.project or PROJECTS
    driver = replay_binary() if "multi" in projects else None
    for project in projects:
        for mode in args.mode or ("A", "B"):
            print(project, mode, flush=True)
            first = replay = None
            if project == "multi":
                seed_first, first = original_first(args.prior_pin.resolve(strict=True), mode)
                replay = (driver, seed_first)
            root = setup(writer=mode, project=project, replay=replay)
            w, book, component, _ = writer_fault(root, mode, project)
            manifest = check_window(root, w, book, component, mode, first=first)
            result = dict(project=project, mode=mode, window=w, interrupted=component.name,
                          historical_calls=len(first["calls"]) if first else 0,
                          historical_tokens=first["first"]["tokens"] if first else 0,
                          operations=manifest["operations"], unsettled=manifest["unsettled"],
                          receipts=manifest["receipts"], development_calls=0)
            (root / "result.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
