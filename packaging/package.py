import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.3.27+4.4"
REL = Path("releases")/VERSION
BUNDLE = Path("releases")/f"superloop-{VERSION}-macos-arm64.tar.gz"
BIN = REL/"superloop"
ASSETS = [Path(p) for p in Path(__file__).with_name("assets.txt").read_text().splitlines()]
PROJECTS = ["pure","multi","database","web","modules"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    executable = ROOT/"target/release/superloop"
    if subprocess.check_output([executable,"--version"],text=True).strip()!=f"superloop {VERSION}":
        raise ValueError("wrong binary")
    data = {path:(ROOT/path).read_bytes() for path in ASSETS}
    data[BIN] = executable.read_bytes()
    data[REL/"README.md"] = Path(__file__).with_name("GUIDE.md").read_bytes()
    files = {str(k):digest(v) for k,v in data.items()}
    index = dict(version=VERSION,schema=1,project="units",target="aarch64-apple-darwin",files=files,
                 projects=PROJECTS, previous_compatible=["0.3.27"], rollback="switch_closed_read_only",
                 optional_projects={"modules":["node-runtime"],"web":["node-runtime","playwright","chromium"]}, modes=["A","B"],
                 external=["git","sandbox-exec","python3.14","codex"],
                 optional_B=["node","codebuddy","bridge","agent-rack"])
    data[REL/"manifest.json"] = (json.dumps(index,indent=2,sort_keys=True)+"\n").encode()
    return data


def package(data):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as tar:
        for path,content in sorted(data.items()):
            member=tarfile.TarInfo(str(path))
            member.size=len(content)
            member.mode=0o755 if path==BIN else 0o644
            tar.addfile(member,io.BytesIO(content))
    return gzip.compress(buf.getvalue(),mtime=0)


def write(root):
    data=build()
    bundle=package(data)
    root.mkdir(parents=True,exist_ok=True)
    for name,content in data.items():
        path=root/name
        if path.exists():
            if path.resolve()!=path or path.read_bytes()!=content:
                raise ValueError(f"existing file differs: {path}")
            continue
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:
            stream.write(content)
        path.chmod(0o755 if name==BIN else 0o644)
    for path,content in [(root/BUNDLE,bundle),(root/(str(BUNDLE)+".sha256"),
                          f"{digest(bundle)}  {BUNDLE.name}\n".encode())]:
        if not path.exists():
            with path.open("xb") as stream:
                stream.write(content)
        elif path.read_bytes()!=content:
            raise ValueError(f"old package present: {path}")
    print(root)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--install",action="store_true")
    args=parser.parse_args()
    if args.install:
        write(ROOT)
    else:
        (ROOT / "var").mkdir(exist_ok=True)
        write(Path(tempfile.mkdtemp(dir=ROOT / "var", prefix="pilot327-")))
