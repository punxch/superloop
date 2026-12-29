"""Freeze or verify the single registered 3.24c project. Only freeze writes a file."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2] / "var/phase3-24c"
PYTHON = Path("/opt/homebrew/bin/python3.14")
SANDBOX = Path("/usr/bin/sandbox-exec")
BASELINE = "239f81a3dbda4d00a4e9721f58b3c70eaf6c3de7d20ff8a6e4590e124a28a001"
PUBLIC_CHECK = "3ae7293d136c16ddae58c51fa43317157942a6259a2bf12cba74f61d0a2d6e2c"
REQUIRED = ["public", "private", "repeat", "unchanged"]
PUBLIC = [([], 0), ([2, 5], 7), ([-3, 8, 17], 20), ([12, 13], 24)]
PRIVATE = [
    ([-1], 0), ([0, 1, 11, 12, 13], 36), ([-13, -12, -99], 0),
    ([99, -100, 4, 14, 7], 35), ([6, 6, 6, 6, 6], 30),
    ([10**24, 11, -(10**24), 3], 26),
]
IDS = {"job_id", "step_id", "attempt_id", "operation_id", "call_id"}

# Both programs run in the restricted process. Only the verifier gets the oracle.
DRIVER = """
import json, runpy, sys
packed_units = runpy.run_path("units.py")["packed_units"]
results = []
for items in json.load(sys.stdin):
    try:
        value = packed_units(items)
    except Exception:
        value = None
    results.append([value if type(value) is int else None, items])
print(json.dumps(results))
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read(path):
    require(path.resolve() == path and path.is_file(), "invalid file")
    info = path.stat()
    require(info.st_nlink == 1 and info.st_size <= 16384, "invalid file identity or size")
    return path.read_bytes()


def contract():
    environment = {
        "python": sha(PYTHON.read_bytes()),
        "sandbox": sha(SANDBOX.read_bytes()),
        "version": sys.version,
        "platform": os.uname().release,
    }
    require(REQUIRED and len(set(REQUIRED)) == len(REQUIRED), "invalid required checks")
    return {
        "required": REQUIRED,
        "public": PUBLIC,
        "private": PRIVATE,
        "command": [str(PYTHON), "-IB", "check.py"],
        "checker_ref": sha(Path(__file__).read_bytes()),
        "public_ref": PUBLIC_CHECK,
        "baseline_ref": BASELINE,
        "environment_ref": sha(encoded(environment)),
    }


def freeze(root, spec):
    require(sha(read(root / "repo/units.py")) == BASELINE, "unregistered baseline")
    require(sha(read(root / "repo/check.py")) == PUBLIC_CHECK, "unregistered public check")
    vault = root / "vault"
    require(vault.resolve() == vault and vault.is_dir(), "invalid vault")
    raw = encoded(spec)
    with (vault / "contract.json").open("xb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    return {"contract_ref": sha(raw), "environment_ref": spec["environment_ref"], "required": REQUIRED}


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field")
    return obj


def request():
    data = sys.stdin.buffer.read(4097)
    require(len(data) <= 4096, "oversized request")
    obj = json.loads(data, object_pairs_hook=unique_object)
    require(type(obj) is dict and obj.keys() == IDS | {"epoch", "candidate_ref", "contract_ref"},
            "invalid request")
    require(type(obj["epoch"]) is int and obj["epoch"] > 0, "invalid epoch")
    require(all(type(obj[key]) is str and obj[key].strip() for key in IDS), "invalid identity")
    return obj


def validate_candidate(source):
    # Match the exact declaration, then allow only expressions over the input integers.
    text = source.decode("utf-8")
    require(not re.search(r"coding[=:]", "\n".join(text.splitlines()[:2])), "encoding directive")
    tree = ast.parse(text)
    require(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef), "expected one function")
    fn = tree.body[0]
    require(len(fn.body) == 1 and isinstance(fn.body[0], ast.Return), "expected a single return")
    expression = fn.body.pop().value
    template = ast.parse("def packed_units(items): pass")
    template.body[0].body.clear()
    require(ast.dump(tree) == ast.dump(template), "invalid declaration")
    allowed = (ast.Call, ast.Name, ast.Load, ast.Store, ast.Constant, ast.GeneratorExp,
               ast.ListComp, ast.comprehension, ast.Compare, ast.IfExp, ast.Lt, ast.Gt,
               ast.LtE, ast.GtE, ast.Eq, ast.NotEq, ast.UnaryOp, ast.USub)
    require(expression is not None, "missing return value")
    nodes = list(ast.walk(expression))
    require(len(nodes) <= 100, "expression too large")
    names = {"items", "min", "max", "sum"}
    generators = [node for node in nodes if isinstance(node, ast.comprehension)]
    require(len(generators) <= 1, "nested comprehension")
    for gen in generators:
        require(isinstance(gen.target, ast.Name) and isinstance(gen.iter, ast.Name)
                and gen.iter.id == "items" and not gen.is_async, "invalid comprehension")
        names.add(gen.target.id)
    for node in nodes:
        require(isinstance(node, allowed), "unsupported expression")
        if isinstance(node, ast.Call):
            require(isinstance(node.func, ast.Name) and node.func.id in {"sum", "min", "max"},
                    "unsupported call")
        elif isinstance(node, ast.Name):
            require(node.id in names, "unsupported name")
        elif isinstance(node, ast.Constant):
            require(type(node.value) is int, "expected integer")


def run_child(sealed, args, payload, processes):
    policy = f"""
(version 1)
(allow default)
(deny network* file-write* file-read* process-fork)
(allow file-read* (literal "/") (subpath "/System") (subpath "/usr/lib")
    (subpath "/opt/homebrew/Cellar/python@3.14") (literal "{PYTHON}")
    (literal "/dev/null") (literal "{sealed}") (literal "{sealed}/units.py") (literal "{sealed}/check.py"))
(allow file-read-metadata (literal "/opt") (literal "/opt/homebrew") (literal "/opt/homebrew/bin")
    (literal "/opt/homebrew/opt") (literal "/opt/homebrew/opt/python@3.14")
    (literal "/opt/homebrew/Cellar"))
"""
    with subprocess.Popen([SANDBOX, "-p", policy, *args], cwd=sealed, env={},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            out, err = child.communicate(payload, timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
    processes.append({"pid": child.pid, "exit_code": child.returncode, "reaped": child.poll() is not None,
                      "stdout_ref": sha(out), "stderr_ref": sha(err)})
    if child.returncode == 1 and err.endswith(b"ValueError: public example failed\n"):
        return None
    require(child.returncode == 0 and not err, f"restricted runner failed with exit {child.returncode}")
    return out


def verify(root, spec, req):
    sealed = root / "sealed"
    raw = read(root / "vault/contract.json")
    require(sha(raw) == req["contract_ref"] and raw == encoded(spec), "contract mismatch")
    source = read(sealed / "units.py")
    require(sha(source) == req["candidate_ref"], "candidate mismatch")
    require(sha(read(sealed / "check.py")) == PUBLIC_CHECK, "public check mismatch")
    validate_candidate(source)
    processes = []
    marker = run_child(sealed, spec["command"], b"", processes)
    cases = spec["public"] + spec["private"]
    inputs = [items for items, _ in cases]
    expected = [answer for _, answer in cases]
    runs = []
    for _ in range(2):
        out = run_child(sealed, [PYTHON, "-IBS", "-c", DRIVER], encoded(inputs), processes)
        runs.append(json.loads(out))
    values = [value for value, _ in runs[0]]
    unchanged = [items for _, items in runs[0]] == inputs
    n = len(spec["public"])
    results = {
        "public": marker == b"SL324_PUBLIC_OK\n" and values[:n] == expected[:n],
        "private": values[n:] == expected[n:],
        "repeat": runs[0] == runs[1],
        "unchanged": unchanged,
    }
    require(read(sealed / "units.py") == source and sha(read(sealed / "check.py")) == PUBLIC_CHECK
            and read(root / "vault/contract.json") == raw, "inputs changed during verification")
    return {
        **req, "environment_ref": spec["environment_ref"],
        "checks": [{"id": key, "status": "PASS" if results[key] else "FAIL"} for key in REQUIRED],
        "processes": processes,
    }


def main():
    os.umask(0o077)
    _, path, mode = sys.argv
    root = Path(path).absolute()
    require(root.parent == ROOT and root.resolve() == root and re.fullmatch(r"[\w.-]+", root.name)
            and root.is_dir(), "invalid run path")
    require(mode in {"freeze", "verify", "interrupt"}, "invalid mode")
    spec = contract()
    if mode == "freeze":
        report = freeze(root, spec)
    else:
        report = verify(root, spec, request())
        if mode == "interrupt":
            return 75
    print(json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, SyntaxError, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
