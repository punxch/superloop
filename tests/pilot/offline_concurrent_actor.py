"""Local A responses only. Hold each review after the actual sandbox writer has exited."""
from pathlib import Path
import json
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_, path, role = sys.argv
run = Path(path)
assert (ROOT / "offline-only").is_file() and run.parent == ROOT / "var/phase3-24c"
assert run.name.endswith("-pure-S1-T1")

if role == "write":
    sys.path.insert(0, str(HERE))
    import direct_writer
    direct_writer.main()
elif role in ("scope", "author", "review"):
    # Positive counts are required by the protocol. These are synthetic units.
    reply = dict(role=role, files=["units.py"], thread="offline-" + role, exit=0,
                 usage=dict(input_tokens=2, output_tokens=1))
    candidate = (ROOT / "offline-candidate").read_bytes()
    if role == "author":
        reply["content"] = candidate.decode()
    if role == "review":
        assert (run / "sealed/units.py").read_bytes() == candidate
        assert (run / "vault/revoked").is_file()
        (ROOT / ("waiting-" + run.name)).touch(exist_ok=False)
        limit = time.monotonic() + 60
        while not (ROOT / ("release-" + run.name)).exists() and not (ROOT / "closing").exists():
            if time.monotonic() >= limit:
                raise TimeoutError("offline review")
            time.sleep(0.05)
        reply.update(diff_ok=True, public_ok=True)
    print(json.dumps(reply))
else:
    sys.exit(2)
