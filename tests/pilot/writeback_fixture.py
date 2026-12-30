"""Issue #13. Local fixtures only. No product entry point, remote or user repository."""
import json
import os
import shutil
import subprocess

from history_v2 import digest, inventory, raw


ACTIONS = ("writeback", "commit", "push", "merge", "deploy")
FIELDS = {"target", "project", "mode", "base", "files", "reviewer", "rollback",
          "checks", "proof", "receipt", "isolated"}


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def approved(scope, decision, action):
    """One simulated review applies to exactly one action on one snapshot."""
    if (action not in ACTIONS or not isinstance(decision, dict) or not isinstance(scope, dict)
            or scope.keys() != FIELDS or not all(scope.values()) or scope["isolated"] is not True
            or scope["reviewer"] != "fixture-reviewer" or scope["rollback"] != "reverse-exact-patch"):
        return False
    expected = dict(scope, action=action, approved=True)
    return json.dumps(decision, sort_keys=True) == json.dumps(expected, sort_keys=True)


def identity(path):
    require(path.resolve() == path and path.is_dir(), "target")
    info = path.stat()
    return [info.st_dev, info.st_ino]


def state(path):
    """Include file identity, modes and timestamps to detect write-then-restore."""
    result = {}
    for p in path.rglob("*"):
        info = p.lstat()
        data = os.readlink(p) if p.is_symlink() else digest(raw(p)) if p.is_file() else None
        result[str(p.relative_to(path))] = (info.st_dev, info.st_ino, info.st_mode,
                                          info.st_mtime_ns, info.st_ctime_ns, data)
    return result


class Sample:
    """Seed a private index and two synthetic base revisions. No patch is committed."""

    def __init__(self, source, parent, mode, files, proof, receipt, checks):
        self.folder = parent / "sample"
        self.folder.mkdir(mode=0o700)
        self.tree = self.folder / "tree"
        self.meta = self.folder / "metadata"
        # The only target is this freshly created copy, never a linked worktree.
        self.before = inventory(source)
        shutil.copytree(source, self.tree)
        for name in self.before:
            # The tests run with a private umask. Use that same mode on the seed.
            (self.tree / name).chmod(0o600)
        self.meta.mkdir()
        self.ids = [identity(p) for p in (self.folder, self.tree, self.meta)]
        require(inventory(self.tree) == self.before, "copy")
        self.git("init", "-q", "--template=", "--initial-branch=fixture")
        self.git("add", "--", ".")
        tree = self.git("write-tree").strip().decode()
        self.base = self.git("commit-tree", tree, "-m", "registered fixture").strip().decode()
        self.drift = self.git("commit-tree", tree, "-p", self.base, "-m", "different revision").strip().decode()
        self.git("update-ref", "HEAD", self.base)
        require(not self.git("remote"), "remote")
        self.config = digest(raw(self.meta / "config"))
        self.index = digest(raw(self.meta / "index"))
        self.modes = {name: (self.tree / name).stat().st_mode for name in self.before}
        self.scope = dict(target=self.ids, project=source.name, mode=mode, base=self.base,
                          files=sorted(files), reviewer="fixture-reviewer", rollback="reverse-exact-patch",
                          checks=checks, proof=proof, receipt=receipt, isolated=True)
        self.used = False
        self.applied = False

    def git(self, *args, data=None):
        require(args[0] in {"init", "add", "write-tree", "commit-tree", "update-ref", "remote",
                            "rev-parse", "apply", "status"}, "unsupported")
        if hasattr(self, "index"):
            require(args[0] not in {"init", "write-tree", "commit-tree"}, "seed complete")
            require(digest(raw(self.meta / "config")) == self.config, "config")
        require(self.ids == [identity(p) for p in (self.folder, self.tree, self.meta)], "target")
        env = dict(GIT_DIR=str(self.meta), GIT_WORK_TREE=str(self.tree), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL="/dev/null", GIT_OPTIONAL_LOCKS="0", GIT_ALLOW_PROTOCOL="",
                   HOME=str(self.folder), PATH="/usr/bin:/bin", LC_ALL="C")
        for key in ("GIT_AUTHOR", "GIT_COMMITTER"):
            env[key + "_NAME"] = "Fixture"
            env[key + "_EMAIL"] = "fixture@example.invalid"
        return subprocess.run(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                              cwd=self.tree, env=env, capture_output=True, input=data,
                              check=True, timeout=12).stdout

    def verify_base(self):
        require(self.git("rev-parse", "HEAD").strip().decode() == self.base, "revision")
        require(digest(raw(self.meta / "index")) == self.index, "index")

    def verify_tree(self, expected):
        require(sorted(p.name for p in self.tree.iterdir()) == sorted(expected), "paths")
        for name, sha in expected.items():
            path = self.tree / name
            info = path.lstat()
            require(info.st_mode == self.modes[name] and info.st_nlink == 1, "identity")
            require(digest(raw(path)) == sha, "content")

    def verify_candidate(self, candidate):
        encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()
        require(digest(encoded) == self.scope["proof"]["candidate"], "candidate")

    def preflight(self, decision, patch, candidate):
        require(not self.used, "spent")
        require(approved(self.scope, decision, "writeback"), "authorization")
        self.verify_base()
        self.verify_tree(self.before)
        proof = self.scope["proof"]
        names = self.scope["files"]
        require(candidate.keys() == self.before.keys() and
                sorted(n for n in candidate if self.before[n] != candidate[n]) == names, "candidate scope")
        self.verify_candidate(candidate)
        entries = self.git("apply", "--numstat", "-z", "-", data=patch).split(b"\0")
        require(entries[-1] == b"" and
                sorted(e.split(b"\t", 2)[-1] for e in entries[:-1]) == [n.encode() for n in names], "patch scope")
        require(digest(patch) == proof["diff"], "patch")
        self.git("apply", "--whitespace=error", "--check", "-", data=patch)

    def apply(self, decision, patch, candidate):
        self.preflight(decision, patch, candidate)
        self.used = True
        self.git("apply", "--whitespace=error", "-", data=patch)
        self.applied = True
        self.verify_base()
        self.verify_tree(candidate)

    def reverse(self, patch, candidate):
        require(self.applied, "not applied")
        self.verify_base()
        require(digest(patch) == self.scope["proof"]["diff"], "patch")
        self.verify_candidate(candidate)
        self.verify_tree(candidate)
        self.git("apply", "--reverse", "--whitespace=error", "--check", "-", data=patch)
        self.git("apply", "--reverse", "--whitespace=error", "-", data=patch)
        self.verify_base()
        self.verify_tree(self.before)
        require(not self.git("status", "--porcelain=v1", "-z", "--untracked-files=all"), "not restored")
        self.applied = False
