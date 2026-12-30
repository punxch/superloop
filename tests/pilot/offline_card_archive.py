"""Isolated source checks for #9/#12. Never package a build or install it in the host."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from offline_recovery import ROOT, package, pilot, read

# Only in a private copy of the Rust source. Pause *after* syncing the real temporary
# card and *before* publishing it. The Python test checks its exact bytes and owner.
PAUSE = '''    if path.ends_with("cards/0005.md") {
        let mut marker = File::create_new("offline-card-ready")?;
        writeln!(marker, "{}", std::process::id())?;
        marker.sync_all()?;
        std::thread::sleep(std::time::Duration::from_secs(10));
        anyhow::bail!("missed the archive interruption");
    }
'''


def compile_pilot(*, pause):
    source = ROOT
    work = Path(tempfile.mkdtemp(prefix="offline-card-build-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    args = ["cargo", "build", "--locked", "--offline", "--release", "--bin", "superloop",
            "--target-dir", str(work / "target"), "--message-format=json"]
    if pause:
        source = work / "source"
        source.mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "crates", "extensions", "packaging/assets.txt",
                     "tests/phase3-25/projects", "tests/phase3-25/locks"):
            dest = source / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            if (ROOT / name).is_dir():
                shutil.copytree(ROOT / name, dest, symlinks=True)
            else:
                shutil.copyfile(ROOT / name, dest)
        rust = source / "crates/adapters/src/desk/pilot.rs"
        original = rust.read_text()
        point = "    tmp.persist_noclobber(path)?;"
        assert original.count(point) == 1 and "tmp.as_file().sync_all()?;\n" + point in original
        rust.write_text(original.replace(point, PAUSE + point))
    build = subprocess.check_output(args, cwd=source, text=True, timeout=180)
    binary, = [Path(row["executable"]) for line in build.splitlines()
               if (row := json.loads(line)).get("executable") and row["target"]["name"] == "superloop"]
    assert binary.resolve() == binary == work / "target/release/superloop"
    return binary.read_bytes()


def stage_binary(root, data):
    # The caller has just extracted and verified the pinned archive in a new root.
    assert root.parent == ROOT / "var" and root.name.startswith("offline-rejected-fault-")
    assert not (root / "var/phase3-27/control.json").exists()
    manifest = root / package.REL / "manifest.json"
    meta = read(manifest)
    executable = root / package.BIN
    assert executable.read_bytes() == (ROOT / package.BIN).read_bytes()
    staged = executable.with_suffix(".source")
    with staged.open("xb") as f:
        f.write(data)
    staged.chmod(0o700)
    staged.replace(executable)
    meta["files"][str(package.BIN)] = sha256(data).hexdigest()
    manifest.write_text(json.dumps(meta, sort_keys=True))
    assert pilot(root, "doctor")["verified"]
    print("Local test executable:", meta["files"][str(package.BIN)], flush=True)
