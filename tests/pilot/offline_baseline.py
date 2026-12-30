"""Immutable release identities for #10–15. The test version never selects the live installation."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess

from history_v2 import digest, raw, require


@dataclass(frozen=True)
class Release:
    version: str
    commit: str
    bundle: str
    manifest: str
    binary: str

    @property
    def directory(self):
        return Path("releases") / self.version

    @property
    def archive(self):
        return Path("releases") / f"superloop-{self.version}-macos-arm64.tar.gz"

    def files(self, root, assets):
        """Read pinned installed bytes, independent of the latest compiler output."""
        path = self.directory / "manifest.json"
        index = raw(root / path)
        require(digest(index) == self.manifest, "release manifest")
        meta = json.loads(index)
        require(meta["version"] == self.version and meta["schema"] == 1, "release identity")
        files = {Path(k): v for k, v in meta["files"].items()}
        binary = self.directory / "superloop"
        require(set(files) == set(assets) | {binary, self.directory / "README.md"}, "asset set")
        require(files[binary] == self.binary, "release executable identity")
        data = {name: raw(root / name) for name in files}
        require(all(digest(data[name]) == value for name, value in files.items()), "installed bytes")
        return {**data, path: index}

    def verify(self, root, assets):
        ref = f"refs/tags/v{self.version}^{{commit}}"
        commit = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "--verify", ref],
                                         cwd=root, text=True).strip()
        require(commit == self.commit, "release tag")
        require(digest(raw(root / self.archive)) == self.bundle, "release archive")
        require(raw(root / (str(self.archive) + ".sha256")) ==
                f"{self.bundle}  {self.archive.name}\n".encode(), "archive checksum")
        self.files(root, assets)


LEGACY = Release(
    "0.3.27+4.2", "0878cab59d18c5301a5832f1f766ae1ff1b07973",
    "63ffd726ff0198e92dc15ca80d324c13e619cd5e205556f7b18bef88d807fc15",
    "833fbef08da7e15fc50033c9d97dfbd17d91387392d83a12b6fced22b0e15d50",
    "d1a6920ee5753165264f78912566afe4497dbdedaaed3b0dce6aee164a0ef669",
)
CURRENT = Release(
    "0.3.27+4.3", "dc84afb26b569ea6fca6fb58c0f0df5692109980",
    "4532917ae1023725574e3b70a95b8ed288130ececef8c4133d4b5de18b3fc5c0",
    "0b7e286ace7a92958bf7c4b6297063d8f55e3c39419ba5117a7e6f8896e876f4",
    "518cbb70af56ada7a0ae3afee6d32013b8504c16d14ef2c11bf41c081a3f34ee",
)


def release(version):
    for item in (LEGACY, CURRENT):
        if version == item.version:
            return item
    raise ValueError("unsupported offline baseline")


def check_default(root, version):
    """Read the idle host independently from the archive used in the disposable copy."""
    path = root / "var/phase3-27"
    original = raw(path / "control.json")
    ctl = json.loads(original)
    st = path.stat()
    require(ctl == dict(version=version, manifest=release(version).manifest, phase="ready",
                        owner=0, window=None, root=[st.st_dev, st.st_ino]), "default not idle or changed")
    return original


def preflight(root, package, host_version):
    target = release(package.VERSION)
    require(Path(os.environ.get("SUPERLOOP_PACKAGE_ROOT", root)) == root, "unexpected package root")
    control = check_default(root, host_version)
    target.verify(root, package.ASSETS)
    if target.version != host_version:
        release(host_version).verify(root, package.ASSETS)
    require(raw(root / "var/phase3-27/control.json") == control, "default changed")
    print("Verified offline baseline", target.version, target.commit, "host", host_version, flush=True)
    return control
