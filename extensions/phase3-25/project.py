import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / "var/phase3-25"
FIXTURES = ROOT / "tests/phase3-25/projects"
sys.path[:0] = [str(HERE), str(HERE.with_name("phase3-24c"))]
import locks
import scope
from verifier import validate_candidate


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def encoded(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def save(path, value):
    with path.open("xb") as f:
        f.write(encoded(value))
        f.flush()
        os.fsync(f.fileno())


def load(path):
    return json.loads(scope.read(path)[0])


def folder(path):
    path.mkdir(mode=0o700)
    return path


def tree(repo):
    return {name: row["sha256"] for name, row in scope.snapshot(repo).items()}


def git(repo, *args):
    return subprocess.run(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                          env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                               "HOME": "/var/empty", "PATH": "/usr/bin:/bin"},
                          cwd=repo, capture_output=True, check=True, timeout=20).stdout


def delta(work, source, sealed, names):
    temp = shutil.copytree(source, work / "diff")
    git(temp, "init", "-q")
    git(temp, "add", "--", ".")
    for name in names:
        shutil.copyfile(sealed / name, temp / name)
    changed = git(temp, "diff", "--name-only", "-z").decode().split("\0")[:-1]
    need(sorted(names) == changed, "scope differs from patch")
    raw = git(temp, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--binary")
    (work / "delivery.patch").write_bytes(raw)
    return sha(raw)


def apply(repo, patch, reverse=False):
    args = ["apply", "--whitespace=error"] + (["--reverse"] if reverse else [])
    git(repo, *args, "--check", str(patch))
    git(repo, *args, str(patch))


DRIVER = """
import json,sys
sys.path[:0]=sys.argv[1:3]
from quote import quote
import phase25_dep
payload=json.load(sys.stdin)
before=[v[:] for v in payload]
rows=[quote(x) for x in payload]
print(json.dumps([rows,before==payload,phase25_dep.__file__]))
"""


def quote_check(repo, site, temp, limit, extra):
    rows = load(repo / "regression.json")
    private = [[-1], [limit] * 5, [0, -20, limit + 9, 1], [0, 4, 5, 14]]
    def expected(items):
        return sum(min(limit, max(0, i)) - (min(extra, max(0, i)) if extra else 0) for i in items)
    inputs = [r[0] for r in rows] + private
    amounts = [r[1] for r in rows] + [expected(i) for i in private]
    cmd = [sys.executable, "-IBS", "-c", DRIVER, str(repo), str(site)]
    proc = subprocess.run(cmd, cwd=temp, env={"HOME": str(temp), "TMPDIR": str(temp)},
                          input=encoded(inputs), capture_output=True, timeout=12, check=True)
    values, unchanged, module = json.loads(proc.stdout)
    need(module == str(site / locks.MODULE) and unchanged and len(values) == len(inputs), "input or import")
    public = all(v.get("amount") == n for v, n in zip(values[:len(rows)], amounts))
    correct = [v.get("amount") for v in values] == amounts
    field = all(v.get("label") == str(n) for v, n in zip(values, amounts))
    return dict(passed=public and correct and field, public=public, amounts=correct,
                field=field, unchanged=unchanged, output=sha(proc.stdout), dependency=module)


def keys(alias):
    names = ["project.py", "locks.py", "scope.py", "profiles.json"]
    tools = [Path(sys.executable), Path("/usr/bin/git"), Path("/usr/bin/sandbox-exec"),
             HERE.with_name("phase3-24c") / "verifier.py"]
    if alias in ("database", "web", "modules"):
        import integration
        names.append("integration.py")
        if alias == "database":
            names.append("integration_database.py")
        if alias != "database":
            tools.append(integration.NODE)
        if alias == "web":
            names.append("integration_web.cjs")
            modules = integration.RUNTIME / "node_modules"
            registry = modules / "playwright-core/browsers.json"
            revision, = (b["revision"] for b in load(registry)["browsers"]
                         if b["name"] == "chromium-headless-shell")
            need(revision.isdigit(), "browser revision")
            executable = (Path(integration.BROWSERS) / f"chromium_headless_shell-{revision}"
                          / "chrome-headless-shell-mac-arm64/chrome-headless-shell")
            tools.extend([modules / "playwright/package.json", registry, executable])
    def fingerprint(path):
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    return {str(p): fingerprint(p) for p in [*tools, *(HERE / name for name in names)]}


def test(repo, temp, site, cfg, alias):
    before = scope.snapshot(repo)
    for f in cfg["limits"]:
        validate_candidate(scope.read(repo / f)[0])
    if alias in ("pure", "multi"):
        result = quote_check(repo, site, temp, cfg["limits"]["units.py"], cfg["limits"].get("returns.py"))
    else:
        import integration
        result = integration.check_fixture(alias, repo, temp, cfg["limits"]["units.py"])
    need(before == scope.snapshot(repo), "project was modified by test")
    return result


def prepare(work, alias, mode):
    cfg = load(HERE / "profiles.json")[alias]
    need(mode in cfg["modes"], "unsupported mode")
    source = FIXTURES / alias
    need(source.resolve() == source and tree(source) == load(HERE / "sources.json")[alias],
         "registered source changed")
    site = locks.install(folder(work / "env"), cfg["lock"])
    spec = dict(alias=alias, profile=cfg, tools=keys(alias), original=scope.snapshot(source),
                environment=locks.inspect_env(site, cfg["lock"]))
    save(work / "contract.json", spec)
    original = shutil.copytree(source, work / "before")
    negative = test(original, folder(work / "negative"), site, cfg, alias)
    need(negative["passed"] is False, "baseline unexpectedly passed")
    save(work / "negative.json", negative)
    return dict(contract=sha(encoded(spec)), baseline=sha(encoded(tree(source))),
                checks=cfg["checks"], rejected=True)


def current(work):
    spec = load(work / "contract.json")
    alias, cfg = spec["alias"], spec["profile"]
    site, source = work / "env/site", FIXTURES / alias
    need(spec["tools"] == keys(alias) and locks.inspect_env(site, cfg["lock"]) == spec["environment"]
         and spec["original"] == scope.snapshot(source), "source, tool or installation drift")
    return spec, alias, cfg, site, source


def assess(work, batch):
    spec, alias, cfg, site, source = current(work)
    actor = load(BASE / batch / "components.json")
    need(actor["project"] == alias and actor["batch"] == batch and actor["mode"] in cfg["modes"]
         and actor["components"].keys() == cfg["limits"].keys(), "wrong component set")
    changes = {}
    for step, name in enumerate(sorted(cfg["limits"]), 1):
        component = actor["components"][name]
        run = f"{batch}-{alias}-S{step}-T1"
        root = ROOT / "var/phase3-24c" / run
        content = scope.read(root / "sealed/units.py")[0]
        validate_candidate(content)
        setup = load(root / "vault/step.json")
        evidence = json.loads((root / "evidence.json").read_bytes())
        need(component["run"] == run and setup["limit"] == cfg["limits"][name]
             and setup["text"] == f"{alias}/{name}" and component["status"] == "pass"
             and sha(content) == component["candidate"] == evidence["proofs"][0]["candidate"]
             and evidence["state"]["mode"] == actor["mode"] and evidence["trial_receipts"] == [run]
             and not evidence["unsettled"] and evidence["contract"]["baseline_ref"] == tree(source)[name],
             "component evidence differs")
        changes[name] = content
    repo = shutil.copytree(source, work / "repo")
    vault = folder(work / "permit")
    scope.issue(repo, vault, work.name, sorted(changes))
    proof = scope.apply(repo, vault, work.name, changes)
    sealed = shutil.copytree(repo, work / "sealed")
    need(proof["after"] == tree(sealed) and proof["writer_closed"] and proof["lock_released"], "seal")
    report = test(sealed, folder(work / "test"), site, cfg, alias)
    need(report["passed"] is True, "acceptance failed")
    patch = delta(work, source, sealed, changes)
    current(work)
    verdicts = {"public": report.get("public", report["passed"]),
                "private": report.get("amounts", report["passed"])}
    if "field" in cfg["checks"]:
        verdicts["field"] = report["field"]
    else:
        verdicts[alias] = report["passed"]
    return dict(candidate=sha(encoded(tree(sealed))), contract=sha(encoded(spec)),
                verdicts={k: "Pass" if v is True else "Fail" for k, v in verdicts.items()},
                checks=cfg["checks"], proof=proof, report=report, patch=patch)


def retest(work, branch):
    spec, alias, cfg, site, source = current(work)
    temp = folder(work / branch)
    copy = shutil.copytree(source, temp / "copy")
    base = tree(copy)
    need(base == tree(source), "unclean baseline")
    patch = work / "delivery.patch"
    apply(copy, patch)
    need(tree(copy) == tree(work / "sealed"), "patch drift")
    result = test(copy, folder(temp / "test"), site, cfg, alias)
    need(result["passed"] is True, "retest")
    current(work)
    return dict(before=sha(encoded(base)), after=sha(encoded(tree(copy))), report=result,
                patch=sha(patch.read_bytes()))


def reverse(work, branch):
    _, _, _, _, source = current(work)
    copy = work / branch / "copy"
    need(tree(copy) == tree(work / "sealed"), "copy changed")
    apply(copy, work / "delivery.patch", True)
    if branch == "wrong":
        with (copy / "units.py").open("ab") as f:
            f.write(b"\n")
    current(work)
    return dict(restored=sha(encoded(tree(copy))), original=sha(encoded(tree(source))))


def main():
    _, action, foldername, *args = sys.argv
    work = Path(foldername)
    need(work.parent == BASE and work.resolve() == work and work.is_dir(), "workspace")
    os.umask(0o077)
    if action == "prepare":
        return prepare(work, *args)
    if action == "assess":
        return assess(work, *args)
    if action in ("apply", "reverse") and args[0] in ("complete", "wrong", "cancel"):
        return (retest if action == "apply" else reverse)(work, *args)
    if action == "isolation":
        return locks.exercise(folder(work / "locks")) | scope.exercise(folder(work / "scope"))
    if action == "fixed":
        import fixed
        return fixed.exercise(folder(work / "fixed"), *args)
    if action == "checks":
        import clauses
        return clauses.exercise(work)
    raise ValueError("unknown operation")


if __name__ == "__main__":
    print(json.dumps(main(), allow_nan=False))
