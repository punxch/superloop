"""Offline #9. Verify the original observations separately from the new Rust card tests."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history_v2 import digest, raw, read
from offline_migration import AREA, check_time
from offline_orders import stop_time
from offline_recovery import NEW, OLD, ROOT, install, package, pilot

sys.path.insert(0, str(ROOT / "tests/phase3-24d"))
import verify


def archive():
    base = ROOT / "archive/phase3-24d"
    assert verify.ARCHIVE == base
    manifest = read(base / "MANIFEST.json")
    # Restrict the review to the sealed archive. The historical manifest also
    # names mutable working files and the actual desktop workspace.
    rows = [r for r in manifest["files"] if r["path"].startswith("archive/phase3-24d/")]
    assert len(rows) == len({r["path"] for r in rows}) == 158
    for row in rows:
        path = ROOT / row["path"]
        assert path.resolve().is_relative_to(base)
        data = raw(path)
        assert len(data) == row["bytes"] and digest(data) == row["sha256"]

    queue = read(base / "queue.json")
    verify.check_queue(queue)
    replies = read(base / "workbuddy.json")["observations"]

    def observation(seq):
        lines, = [o["lines"] for o in replies if o["seq"] == seq]
        return lines

    missing = [line for line in observation(28) if "尚未确认" in line]
    assert len(missing) == 2
    requests = {row["id"] for row in queue["requests"]}
    for file in ("invalid.txt", "batch.txt"):
        text = raw(base / "malformed" / file).decode().strip()
        body, pos = json.JSONDecoder().raw_decode(text)
        assert text[pos:] == "}" and body["request_id"] not in requests
        assert sum(body["request_id"] in line.split() for line in missing) == 1
        assert all(d["file"] != file for d in queue["deliveries"])
    bad, good = [e for e in queue["events"] if e["detail"].get("op", {}).get("type") == "batch"]
    assert bad["seq"] == 32 and good["seq"] == 33
    assert bad["snapshot"]["jobs"] == queue["events"][30]["snapshot"]["jobs"]
    added = good["snapshot"]["jobs"].keys() - bad["snapshot"]["jobs"].keys()
    assert len(added) == 2 and all(good["snapshot"]["jobs"][j]["order"]["hold"] for j in added)
    for event, label, jobs in ((bad, "整批拒绝", set()), (good, "整批已受理", added)):
        detail = event["detail"]
        assert detail["reply"]["result"] == label and set(detail["reply"]["jobs"]) == jobs
        assert any(detail["file"] in line and label in line for line in observation(33))
    counts = Counter()
    for event in queue["events"]:
        flight = event["snapshot"]["active"]
        counts[flight["mode"] if flight else "idle"] += 1
        original = raw(base / "cards" / f'{event["seq"]:04}.md').decode()
        assert "本步指定作者 " not in original
    assert counts == {"A": 25, "B": 17, "idle": 7}
    print("Historical evidence: 158 hashes, 2 unconfirmed files, 1 refused and 1 held batch.")
    print("Original cards without author lines:", dict(counts), flush=True)


def drill(deadline):
    check_time(deadline)
    control = raw(ROOT / AREA / "control.json")
    config = json.loads(control)
    assert config["version"] == NEW and config["phase"] == "ready" and not config["owner"] and not config["window"]
    assert config["manifest"] == digest(raw(ROOT / package.REL / "manifest.json"))
    archive()
    check_time(deadline)
    root = Path(tempfile.mkdtemp(prefix="offline-prompts-", dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    assert raw(root / package.BIN) == raw(ROOT / package.BIN)
    pilot(root, "activate", NEW)
    try:
        area = root / AREA
        before = raw(area / "control.json")
        for _ in range(2):
            info = pilot(root, "doctor")
            assert info["verified"] and info["version"] == NEW
            assert not info["desktop"] and not info["real_projects"]
        assert before == raw(area / "control.json")
        assert not any((area / "windows").iterdir()) and not any((area / "deliveries").iterdir())
    finally:
        selected = pilot(root, "switch", OLD)
        assert selected["changed"] and not selected["windows"]
        assert selected["selected"]["version"] == OLD and selected["selected"]["phase"] == "rolled_back"
        assert raw(ROOT / AREA / "control.json") == control
        print("Isolated installation rolled back. Default installation unchanged.", flush=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", type=int, required=True, help="absolute Unix deadline for the entire acceptance")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    os.umask(0o077)
    drill(stop_time(args.deadline))
