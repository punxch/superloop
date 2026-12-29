from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import pwd
import select
import socket
import sqlite3
import subprocess

HERE = Path(__file__).resolve().parent
PYTHON = "/opt/homebrew/bin/python3.14"
# The project launcher sets HOME to the isolated work directory.
USER_HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
RUNTIME = USER_HOME / ".cache/codex-runtimes/codex-primary-runtime/dependencies/node"
NODE = RUNTIME / "bin/node"
BROWSERS = str(USER_HOME / "Library/Caches/ms-playwright")


def run(command, scratch, payload):
    result = subprocess.run(command, input=json.dumps(payload), text=True, capture_output=True,
                            cwd=scratch, env={"HOME": str(scratch), "TMPDIR": str(scratch),
                                              "PLAYWRIGHT_BROWSERS_PATH": BROWSERS},
                            check=True, timeout=30)
    return json.loads(result.stdout)


def database(repo, scratch, inputs, expected):
    actual = run([PYTHON, "-IB", HERE / "integration_database.py", repo], scratch, inputs)
    rows = [[n, json.dumps(items)] for n, items in enumerate(inputs, 1)]
    old = dict(version=1, columns=["id", "items"], rows=rows, integrity="ok")
    new = dict(version=2, columns=["id", "items", "units"], integrity="ok",
               rows=[row + [units] for row, units in zip(rows, expected, strict=True)])
    wanted = dict(historical=old, rollback=old, parent_after=old, injected_failure="SQLITE_AUTH",
                  upgrade=new, restart=new, negative="SQLITE_CONSTRAINT_CHECK",
                  null="SQLITE_CONSTRAINT_NOTNULL")
    return {"passed": actual == wanted, "sqlite": actual}


def modules(repo, scratch, inputs, expected):
    payload = run([PYTHON, "-IB", repo / "dispatch.py"], scratch, inputs)
    consumer = [NODE, repo / "invoice.mjs"]
    invoice = run(consumer, scratch, payload)
    rejected = run(consumer, scratch, {"version": 1, "shipments": [{"id": 1}]})
    shipments = [{"id": n, "units": units} for n, units in enumerate(expected, 1)]
    lines = [{"id": n, "cents": units * 25} for n, units in enumerate(expected, 1)]
    passed = (payload == {"version": 1, "shipments": shipments}
              and invoice == {"lines": lines, "total": sum(expected) * 25}
              and rejected == {"error": "invalid shipment"})
    return {"passed": passed, "python": payload, "node": invoice, "missing_units": rejected}


def web(repo, scratch, inputs, expected):
    address = "127.0.0.1"
    duplicate = json.dumps({"id": 100, "items": [2, 3]})

    def retry():
        with closing(HTTPConnection(address, port, timeout=5)) as client:
            client.request("POST", "/orders", duplicate, {"Content-Type": "application/json"})
            response = client.getresponse()
            return [response.status, json.load(response)]

    port = None
    with subprocess.Popen([PYTHON, "-IB", repo / "service.py"], cwd=scratch, text=True,
                          env={"HOME": str(scratch), "TMPDIR": str(scratch)},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            if not select.select([proc.stdout], [], [], 5)[0]:
                raise TimeoutError("web service startup")
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(proc.stderr.read())
            port = int(line)
            proof = run([NODE, HERE / "integration_web.cjs", RUNTIME / "node_modules/playwright",
                         f"http://{address}:{port}"], scratch, inputs)
            if not proof["closed"] or not proof["chromium"]:
                raise RuntimeError("missing browser cleanup evidence")
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(retry) for _ in range(2)]
                concurrent = sorted((job.result() for job in futures), key=lambda row: row[0])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if port:
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind((address, port))

    with closing(sqlite3.connect((scratch / "orders.db").as_uri() + "?mode=ro", uri=True)) as db:
        orders = [list(row) for row in db.execute("SELECT id,units FROM shipments ORDER BY id")]
        journal = [key for key, in db.execute("SELECT shipment FROM journal ORDER BY shipment")]
    rows = [[key, units] for key, units in enumerate(expected, 1)]
    dom = [f"{key}: {units}" for key, units in rows]
    posts = [{"request": {"id": key, "items": inputs[key - 1]}, "status": 201,
              "body": {"id": key, "units": units}} for key, units in rows]
    passed = (proof["browser"] == dict(status=200, posts=posts, dom=dom, reloaded=dom)
              and concurrent == [[201, {"id": 100, "units": 5}], [409, {"error": "duplicate"}]]
              and orders == rows + [[100, 5]]
              and journal == [key for key, _ in orders])
    return {"passed": passed, **proof, "concurrent": concurrent, "orders": orders,
            "journal": journal, "server_pid": proc.pid, "server_exit": proc.returncode, "port_rebound": port}


def check_fixture(alias: str, repo: Path, scratch: Path, limit: int) -> dict:
    checker = {"database": database, "modules": modules, "web": web}[alias]
    if scratch.resolve() != scratch or any(scratch.iterdir()) or scratch.is_relative_to(repo):
        raise ValueError("expected an empty, separate scratch directory")
    regression = json.loads((repo / "regression.json").read_bytes())
    inputs = [case["items"] for case in regression] + [
        [limit, 0, limit], [limit + 1], [-4, 6], [2, -1, limit + 5, limit + 2],
    ]
    expected = [case["units"] for case in regression] + [2 * limit, limit, 6, 2 + 2 * limit]
    return {"original_cases": len(regression), "inputs": inputs, "expected": expected,
            **checker(repo, scratch, inputs, expected)}
