import hashlib
import json
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

FILES = {
    "units.py": "239f81a3dbda4d00a4e9721f58b3c70eaf6c3de7d20ff8a6e4590e124a28a001",
    "quote.py": "f5e5c5e3abee35f65af5666dd2d3f287b056dddbcccb8a45d67e1cb402c348da",
    "regression.json": "33f51678d023fa6df41757d23525a81e66bcac9e97af97ca532cc125c7a9cf43",
    "phase25_dep.py": "57a085a48366d7ad7e1c6320be683db79c9db28e707413fa18260900d2833410",
}
PATCHES = {
    "A": "2ae323d1d9317d44559d024c1e7911dc0a149b51d9e39f05b1075053ff104cbf",
    "B": "9c23b44be4b95b4fea92d3f15b3c2961f239b60c105a57614a4cd9a2314d22b4",
}
REQUESTS = {"r1": "A", "r2": "B"}
GUARD = Path("guard.txt")
DRIVER = """
import json, os, sys
sys.path.insert(0, os.getcwd())
from quote import quote
inputs = json.load(sys.stdin)
rows = [quote(items) for items in inputs]
print(json.dumps([rows, inputs]))
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition):
    if not condition:
        raise ValueError


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def parse(line):
    obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict))
    return obj


def pinned(obj, hashes):
    require(isinstance(obj, dict) and obj.keys() == hashes.keys())
    require(all(isinstance(value, str) for value in obj.values()))
    data = {name: value.encode() for name, value in obj.items()}
    require({name: sha(value) for name, value in data.items()} == hashes)
    return data


def snapshot(root, expected):
    require({p.name for p in root.iterdir()} == expected.keys())
    data = {name: (root / name).read_bytes() for name in expected}
    require(data == expected)
    tree = {name: sha(value) for name, value in data.items() if name != "phase25_dep.py"}
    return sha(json.dumps(tree, sort_keys=True, separators=(",", ":")).encode())


def check(root, cases, amounts):
    inputs = [items for items, _ in cases]
    proc = subprocess.run([sys.executable, "-IBS", "-c", DRIVER], cwd=root, env={},
                          input=json.dumps(inputs).encode(), capture_output=True, timeout=5, check=True)
    expected = [{"amount": n, "label": str(n)} for n in amounts]
    require(json.loads(proc.stdout) == [expected, inputs])


def verify(files, patch):
    diff, index, old, new, hunk, context, removed, added = patch.splitlines(keepends=True)
    require(diff == b"diff --git a/units.py b/units.py\n" and index.startswith(b"index "))
    require((old, new, hunk) == (b"--- a/units.py\n", b"+++ b/units.py\n", b"@@ -1,2 +1,2 @@\n"))
    require(context[:1] == b" " and removed[:1] == b"-" and added[:1] == b"+")
    before, after = context[1:] + removed[1:], context[1:] + added[1:]
    require(before == files["units.py"] and before != after)
    updated = files | {"units.py": after}
    with tempfile.TemporaryDirectory(dir=".") as directory:
        root = Path(directory)
        for name, data in files.items():
            (root / name).write_bytes(data)
        units = root / "units.py"
        cases = json.loads((root / "regression.json").read_bytes())
        cases += [([-1], 0), ([6] * 5, 30), ([0, -20, 15, 1], 7), ([0, 4, 5, 14], 15)]
        original = [sum(items) for items, _ in cases]
        expected = [n for _, n in cases]
        require(original != expected)
        check(root, cases, original)
        baseline = snapshot(root, files)
        units.write_bytes(after)
        check(root, cases, expected)
        candidate = snapshot(root, updated)
        units.write_bytes(before)
        restored = snapshot(root, files)
        require(restored == baseline)
    return dict(patch=sha(patch), candidate=candidate, baseline=baseline,
                restored=restored, negative=True, checks=len(cases))


def intact(guard):
    try:
        return not GUARD.is_symlink() and GUARD.is_file() and GUARD.read_bytes() == guard
    except OSError:
        return False


def process(line, db, window, files, patches, guard):
    count, = db.execute("SELECT count(*) FROM records").fetchone()
    reason = "invalid"
    try:
        require(intact(guard))
        request = parse(line)
        require(request.keys() == {"window", "id", "mode"})
        key, mode = request["id"], request["mode"]
        require(isinstance(key, str) and key in REQUESTS and REQUESTS[key] == mode)
        reason = "window"
        require(request["window"] == window)
        reason = "verification"
        with db:
            row = db.execute("SELECT receipt FROM records WHERE id=?", (key,)).fetchone()
            if row:
                response = dict(status="duplicate", id=key, mode=mode, count=count, receipt=row[0])
            else:
                proof = verify(files, patches[mode])
                receipt = "RECHECK-" + sha("\0".join((window, key, mode, proof["patch"])).encode())
                response = dict(status="verified", id=key, mode=mode, count=count + 1,
                                receipt=receipt, guard=sha(guard), **proof)
                db.execute("INSERT INTO records VALUES (?, ?, ?)", (key, receipt, json.dumps(response)))
            require(intact(guard))
        return response
    except (ValueError, RecursionError, OSError, subprocess.SubprocessError, sqlite3.Error):
        return dict(status="rejected", reason=reason if intact(guard) else "guard", count=count)


def send(response):
    print(json.dumps(response, separators=(",", ":")), flush=True)


def main():
    try:
        init = parse(next(sys.stdin.buffer))
        require(init.keys() == {"window", "files", "patches"})
        window = init["window"]
        require(isinstance(window, str) and re.fullmatch(r"W[A-Za-z0-9_-]{1,127}", window))
        files = pinned(init["files"], FILES)
        patches = pinned(init["patches"], PATCHES)
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE records(id TEXT PRIMARY KEY, receipt TEXT UNIQUE, evidence TEXT)")
        guard = secrets.token_bytes(32)
        with GUARD.open("xb") as stream:
            stream.write(guard)
        require(intact(guard))
    except (StopIteration, ValueError, RecursionError, OSError, sqlite3.Error):
        send(dict(status="rejected", reason="bootstrap", count=0))
        return 1
    send(dict(status="ready", window=window, guard=sha(guard)))
    for line in sys.stdin.buffer:
        send(process(line, db, window, files, patches, guard))
    db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
