"""A-only fixture. Replace model responses and interrupt the real sandbox child."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_, path, role = sys.argv
assert (ROOT / "offline-only").is_file() and Path(path).parent == ROOT / "var/phase3-24c"

if role in ("scope", "author"):
    reply = dict(role=role, files=["units.py"], thread="offline-" + role, exit=0,
                 usage=dict(input_tokens=2, output_tokens=1))
    if role == "author":
        reply["content"] = "# partial\n# remainder must not be written\n"
    print(json.dumps(reply))
elif role == "write":
    sys.path.insert(0, str(HERE))
    import direct_writer

    # Test installation only. The original policy, stdin gate, inode check,
    # file lock, permit consumption, parent wait and exit records all run.
    grant = direct_writer.grant
    point = "    if os.pwrite(fd, body, 0) != len(body):"
    assert grant.CHILD.count(point) == 1
    grant.CHILD = grant.CHILD.replace(point, """    os.pwrite(fd, body[:9], 0)
    os.fsync(fd)
    time.sleep(4)
    os.kill(os.getpid(), 9)
""" + point)
    if (ROOT / "missing-end").exists():
        original = direct_writer.record

        def omit_end(vault, name, data):
            if name != "direct-ended.json":
                original(vault, name, data)

        direct_writer.record = omit_end
    direct_writer.main()
else:
    sys.exit(2)
