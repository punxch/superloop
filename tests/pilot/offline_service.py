"""#7 storage preflight for the released pilot. No service, login, or live activation."""

from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_baseline import CURRENT
from offline_desktop import checked_files
from offline_recovery import NEW, ROOT, check_release, package, pilot, selected


def storage():
    volume = Path("/Volumes") / os.environ["SUPERLOOP_VOLUME"]
    assert volume.parent == Path("/Volumes") and ROOT.is_relative_to(volume)
    assert volume.resolve() == volume and volume.stat().st_dev == ROOT.stat().st_dev
    lines = subprocess.check_output(["/sbin/mount"], text=True, timeout=5).splitlines()
    mount, = [line for line in lines if f" on {volume} (" in line]
    targets = (package.BIN, package.REL / "manifest.json", Path("var/phase3-27/control.json"),
               Path("extensions/phase3-24c/verifier.py"))
    for rel in targets:
        path = ROOT / rel
        assert path.resolve() == path and path.is_file()
    # These are the caller's access checks, never attributed to WorkBuddy.
    flags = mount.split(f" on {volume} (")[1].rstrip(")").split(", ")
    return dict(ignores_ownership="noowners" in flags,
                targets=len(targets), writable=sum(os.access(ROOT / p, os.W_OK) for p in targets),
                writable_parents=sum(os.access((ROOT / p).parent, os.W_OK | os.X_OK) for p in targets),
                assets=len(package.ASSETS),
                writable_assets=sum(os.access(ROOT / p, os.W_OK) for p in package.ASSETS))


def different_volume(work):
    # Copy only release-manifest bytes into a fresh private fixture. No credentials or live state.
    sample = Path(tempfile.mkdtemp(prefix="offline-service-volume-", dir="/private/tmp")).resolve()
    (work / "fixture.path").write_text(str(sample))
    assert sample.stat().st_dev != ROOT.stat().st_dev
    files = CURRENT.files(ROOT, package.ASSETS)
    for name, data in files.items():
        target = sample / name
        assert target.resolve() == target and target.is_relative_to(sample)
        target.parent.mkdir(exist_ok=True, parents=True)
        mode = 0o700 if name == package.BIN else 0o600
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
            f.write(data)
    info = pilot(sample, "doctor")
    assert info["version"] == NEW and info["manifest"] == CURRENT.manifest
    assert not any(info[k] for k in ("volume", "verified", "desktop", "real_projects"))
    assert info["problem"] == "挂载身份不符"
    assert pilot(sample, "activate", NEW, reject=True) == "Error: 挂载身份不符"
    assert not (sample / "var").exists() and CURRENT.files(sample, package.ASSETS) == files
    print("Separate volume: correct package, doctor and activation refused on device identity.")


def submission_samples(work):
    """Simulate a byte-only handoff. Exercise only the sealed 3.25 parser, never dispatch."""
    code = Path("extensions/phase3-25-identity")
    _, verify, _ = checked_files("identity")
    for module in ("stage.py", "dispatch.py"):
        verify(code / module)
    sys.path.insert(0, str(ROOT / code))
    import dispatch
    assert Path(dispatch.__file__) == ROOT / code / "dispatch.py"
    inbox = work / "fixture/inbox"
    inbox.mkdir(parents=True)
    captured = work / "captured"
    captured.mkdir()
    for mode in ("A", "B"):
        # Server chooses the slot. The sender supplies no paths, credentials or command line.
        name = mode.lower() + ".txt"
        path = inbox / name
        payload = f"fixture new pure {mode}".encode()
        for invalid in (payload + b" control", payload + b" path", payload + b" uid",
                        b"other new pure " + mode.encode(), b"fixture stop", b"x" * 1025):
            path.write_bytes(invalid)
            try:
                dispatch.check_request(path, os.getuid(), 0)
            except ValueError:
                continue
            raise AssertionError("unexpected acceptance")
        # Simulate a private receiver writing one bounded message before validation.
        # uid here is the fixture owner's, never evidence of a WorkBuddy process.
        pinned = payload + b"\n"
        path.write_bytes(pinned)
        record = dispatch.check_request(path, os.getuid(), 0)
        assert record["mode"] == mode and record["body"].encode() == payload
        assert sha256(pinned).hexdigest() == record["sha256"]
        slot = captured / name
        with slot.open("xb") as f:
            f.write(pinned)
        path.write_bytes(b"changed")
        try:
            with slot.open("xb"):
                raise AssertionError("duplicate replaced first submission")
        except FileExistsError:
            pass
        assert slot.read_bytes() == pinned
    print("A/B parser: two snapshots, 12 invalid inputs and two duplicate writes refused. No dispatch.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    if not __debug__ or selected != CURRENT or Path.cwd() != ROOT:
        parser.error("Run at the repository root with the pinned +4.3 offline baseline and assertions.")
    remaining = args.deadline - time.time()
    if not 300 < remaining <= 1800:
        parser.error("Use the original acceptance deadline and reserve five minutes for cleanup.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="offline-storage-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    original = check_release()
    try:
        report = storage()
        (work / "storage.json").write_text(json.dumps(report, sort_keys=True))
        print("Caller only:", report, flush=True)
        assert time.monotonic() + 300 < end
        different_volume(work)
        assert time.monotonic() + 300 < end
        submission_samples(work)
    finally:
        assert check_release() == original
    print("No service or desktop identity verified. Keep desktop access disabled.")


if __name__ == "__main__":
    main()
