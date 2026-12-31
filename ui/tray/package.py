"""Build a local macOS accessory alongside the selected CLI. Never start either."""
from hashlib import sha256
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = tomllib.loads((HERE / "Cargo.toml").read_text())["package"]["version"]
RELEASE = ROOT / "releases" / VERSION
TOOLCHAIN = "1.100.0"


def build():
    env = dict(os.environ)
    rustc = subprocess.check_output(["rustup", "which", "--toolchain", TOOLCHAIN, "rustc"], text=True).strip()
    cargo = Path(env.get("CARGO_HOME", Path.home() / ".cargo"))
    env.update(RUSTC=rustc, RUSTFLAGS=f"--remap-path-prefix={cargo}=cargo --remap-path-prefix={ROOT}=superloop")
    subprocess.run(["rustup", "run", TOOLCHAIN, "cargo", "build", "--release", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", HERE / "target"],
                   cwd=ROOT, env=env, check=True)
    return HERE / "target/release/superloop-tray", cargo


def package():
    if not (RELEASE / "superloop").is_file():
        raise SystemExit("请先安装同版本的 Superloop 命令行程序")
    dest = RELEASE / "Superloop.app"
    archive = RELEASE.parent / f"superloop-tray-{VERSION}-r2-macos-arm64.zip"
    digest = archive.with_suffix(".zip.sha256")
    if any(os.path.lexists(p) for p in (dest, archive, digest)):
        raise SystemExit("目标位置已有同版托盘应用或存档，保留原件")
    binary, cargo = build()
    with tempfile.TemporaryDirectory(dir=HERE / "target") as tmp:
        work = Path(tmp)
        app = work / dest.name
        contents = app / "Contents"
        macos, resources = contents / "MacOS", contents / "Resources"
        macos.mkdir(parents=True)
        resources.mkdir()
        shutil.copy2(binary, macos / binary.name)
        license_path = next((cargo / "registry/src").glob("*/gpui-kit-assets-1.2.0/LICENSE-LUCIDE"))
        shutil.copyfile(license_path, resources / "LICENSE-LUCIDE")
        info = dict(CFBundleName="Superloop", CFBundleDisplayName="Superloop", CFBundlePackageType="APPL",
                    CFBundleExecutable=binary.name, CFBundleIdentifier="app.superloop.tray",
                    CFBundleIconFile="Superloop.icns", CFBundleInfoDictionaryVersion="6.0",
                    CFBundleShortVersionString=VERSION.split("+")[0], CFBundleVersion="327.4.5",
                    LSUIElement=True, LSMinimumSystemVersion="14.0", NSHighResolutionCapable=True,
                    NSPrincipalClass="NSApplication", CFBundleDevelopmentRegion="zh_CN")
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        icon = HERE / "target/Build.icns"
        if not icon.exists() or icon.stat().st_mtime_ns < (HERE / "icon.swift").stat().st_mtime_ns:
            icons = work / "Superloop.iconset"
            icons.mkdir()
            subprocess.run(["/usr/bin/swift", "-module-cache-path", HERE / "target/swift-cache",
                            HERE / "icon.swift", icons], check=True)
            subprocess.run(["/usr/bin/iconutil", "-c", "icns", icons, "-o", icon], check=True)
        shutil.copyfile(icon, resources / "Superloop.icns")
        subprocess.run(["/usr/bin/codesign", "--sign", "-", "--timestamp=none", app], check=True)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", app], check=True)
        packed = work / archive.name
        subprocess.run(["/usr/bin/ditto", "-c", "-k", "--keepParent", app, packed], check=True)
        checksum = sha256(packed.read_bytes()).hexdigest()
        packed.rename(archive)
        with digest.open("x") as f:
            f.write(f"{checksum}  {archive.name}\n")
        app.rename(dest)
        print(dest)
        print(checksum, archive.name)


if __name__ == "__main__":
    package()
