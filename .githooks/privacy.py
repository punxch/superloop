"""Check Git's actual index and outgoing objects without printing private values."""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from urllib.parse import unquote_to_bytes


NOREPLY = re.compile(rb"(?:[\w+-]+(?:\[bot\])?@users\.noreply\.github\.com|noreply@github\.com)", re.I)
EMAIL = re.compile(rb"(?<![\w.%+-])[\w.%+-]{1,64}@[\w-]+(?:\.[\w-]+)+")
LOCAL_PATH = re.compile(
    rb"(?<![\w./-])/+(?:System/Volumes/Data/)?"
    rb"(?:Users|Volumes|home|root|mnt|media|(?:private/)?(?:tmp|var/folders))/+"
    rb"""[^\s"'<>/$~{}]""", re.I
)
# Only these exact generated diagrams contain the reviewed Archify feedback address.
ARCHIFY = {
    b"0f2fe9aa1bf5940a09373c9f2b0c16b9d22a7eba",
    b"bb82efff66076245d44402ca962399ddbd1eaf15",
}


def local_names():
    host = socket.gethostname().split(".")[0]
    if host.lower() != "localhost" and "-" in host:
        yield os.fsencode(host)
    parts = Path.cwd().parts
    if len(parts) > 2 and parts[1] == "Volumes":
        yield os.fsencode(parts[2])


NAMES = [re.compile(rb"(?<!\w)" + re.escape(name) + rb"(?!\w)", re.I) for name in local_names()]


def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data, stderr=subprocess.PIPE)


def reject(where, reason):
    sys.exit(f"隐私检查未通过，{where} 检出{reason}。请脱敏后重试，详见 README.md。")


def identity(data, where):
    address = re.search(rb"<([^<>]*)> [0-9]+ [+-][0-9]{4}$", data)
    if not address or not NOREPLY.fullmatch(address[1]):
        reject(where, "非 GitHub noreply 身份邮箱")


def check(data, where, *, diagram=False):
    # Include JSON-escaped, Windows and percent-encoded paths, and UTF-16 ASCII text.
    data = data.replace(b"\0", b"")
    if b"%" in data:
        data = unquote_to_bytes(data)
    data = data.replace(b"\\", b"/")

    def report(match, reason):
        line = data.count(b"\n", 0, match.start()) + 1
        reject(f"{where} 第 {line} 行", reason)

    for pattern in [LOCAL_PATH, *NAMES]:
        match = pattern.search(data)
        if match:
            report(match, "本机路径或设备名")
    if not diagram and b"@" in data:
        for match in EMAIL.finditer(data):
            email = match[0]
            domain = email.split(b"@")[1].lower()
            if domain.rsplit(b".", 1)[1].isdigit():  # Package versions such as python@3.14
                continue
            if NOREPLY.fullmatch(email) or domain in (b"example.com", b"example.org", b"example.net"):
                continue
            if not domain.endswith((b".invalid", b".example", b".test")):
                report(match, "疑似真实邮箱")


def staged():
    for role in ("AUTHOR", "COMMITTER"):
        ident = git("var", f"GIT_{role}_IDENT").strip()
        identity(ident, role)
        check(ident, role)
    # Read blob IDs from the index, even on the first commit or a partial stage.
    fields = iter(git("diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames",
                      "--diff-filter=AMT", "--no-ext-diff").split(b"\0")[:-1])
    for header, path in zip(fields, fields):
        _, mode, _, oid, _ = header.split()
        check(path, "暂存文件名")
        if mode != b"160000":  # A submodule's commit lives in a different repository.
            yield oid, path


def outgoing():
    tips = set()
    for line in sys.stdin.buffer:
        _, oid, remote, _ = line.split()
        if oid.strip(b"0"):  # Deletions send no objects.
            check(remote, "远端引用名")
            tips.add(oid)
    if not tips:
        return
    # Scan all reachable commits and annotated tags, including first pushes and
    # intermediate commits whose private data was removed in a later commit.
    objects = git("rev-list", "--objects", "--stdin", data=b"\n".join(tips) + b"\n")
    for entry in objects.splitlines():
        oid, _, path = entry.partition(b" ")
        yield oid, path


def scan(objects):
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as batch:
        for oid, path in objects:
            batch.stdin.write(oid + b"\n")
            batch.stdin.flush()
            actual, kind, size = batch.stdout.readline().split()
            data = batch.stdout.read(int(size))
            if actual != oid or batch.stdout.read(1) != b"\n":
                raise ValueError("incomplete object")
            where = oid[:10].decode()
            if kind == b"tree":
                # Each tree entry is "mode filename\0" followed by a raw object ID.
                offset = 0
                while offset < len(data):
                    end = data.index(b"\0", offset)
                    check(data[offset:end], "历史文件名")
                    offset = end + 1 + len(oid) // 2
            elif kind == b"blob":
                check(path, "文件名")
                check(data, f"{os.fsdecode(path)!r} ({where})", diagram=oid in ARCHIFY)
            else:
                header = data.partition(b"\n\n")[0]
                for line in header.splitlines():
                    if line.startswith((b"author ", b"committer ", b"tagger ")):
                        identity(line, where)
                check(data, where)


if __name__ == "__main__":
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    try:
        if sys.argv[1] == "commit-msg":
            check(Path(sys.argv[2]).read_bytes(), "提交说明")
        elif sys.argv[1] == "pre-commit":
            scan(staged())
        elif sys.argv[1] == "pre-push":
            scan(outgoing())
        else:
            sys.exit("未知 Git 钩子")
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit("隐私检查未能读取完整的 Git 数据，操作已停止。")
