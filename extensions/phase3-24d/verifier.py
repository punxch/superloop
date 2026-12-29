"""Freeze a parameterized public check and verify sealed candidates with 3.24c."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from variant import HERE, LEGACY, checker, load_step

TEMPLATE = HERE.parents[1] / "tests/phase3-24c/project/check.py"
TEMPLATE_REF = checker.PUBLIC_CHECK
EXAMPLES = repr(checker.PUBLIC).encode()


def contract(step):
    limit = step.limit
    checker.PUBLIC = [([], 0), ([1, 2], 3), ([-3, limit - 1, limit + 5], 2 * limit - 1),
                      ([limit, limit + 1], 2 * limit)]
    checker.PRIVATE = [
        ([-1], 0), ([0, 1, limit - 1, limit, limit + 1], 3 * limit),
        ([-limit, -limit - 1, -99], 0), ([limit + 5, -100, 2, limit + 1, 1], 2 * limit + 3),
        ([limit] * 5, 5 * limit), ([10**24, limit - 1, -(10**24), 3], 2 * limit + 2),
    ]
    template = checker.read(TEMPLATE)
    checker.require(checker.sha(template) == TEMPLATE_REF and template.count(EXAMPLES) == 1,
                    "unregistered template")
    public = template.replace(EXAMPLES, repr(checker.PUBLIC).encode())
    checker.PUBLIC_CHECK = checker.sha(public)
    scripts = (LEGACY / "verifier.py", HERE / "verifier.py", HERE / "variant.py")
    hashes = {str(path.relative_to(HERE.parent)): checker.sha(path.read_bytes()) for path in scripts}
    spec = checker.contract()
    spec.update(limit=limit, challenge=step.challenge, checker_ref=checker.sha(checker.encoded(hashes)))
    return spec, public


def freeze(run, spec, public):
    repo = run / "repo"
    check = repo / "check.py"
    checker.require(not os.path.lexists(repo / ".git")
                    and not os.path.lexists(run / "vault/contract.json"), "already initialized")
    checker.require(checker.sha(checker.read(repo / "units.py")) == checker.BASELINE
                    and checker.sha(checker.read(check)) in {TEMPLATE_REF, checker.PUBLIC_CHECK},
                    "unregistered project")
    check.write_bytes(public)
    return checker.freeze(run, spec)


def verify(run, spec, req, delay):
    cancel = run / "vault/cancel"
    if delay:
        checker.require(checker.sha(checker.read(run / "sealed/units.py")) == req["candidate_ref"],
                        "candidate mismatch")
    deadline = time.monotonic() + delay
    while not os.path.lexists(cancel):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            report = checker.verify(run, spec, req)
            return None if os.path.lexists(cancel) else report
        time.sleep(min(remaining, 0.1))
    return None


def main():
    os.umask(0o077)
    _, path, mode = sys.argv
    checker.require(mode in {"freeze", "verify", "interrupt"}, "invalid mode")
    run = Path(path).absolute()
    step = load_step(run)
    spec, public = contract(step)
    if mode == "freeze":
        report = freeze(run, spec, public)
    elif mode == "interrupt":
        checker.verify(run, spec, checker.request())
        return 75
    else:
        report = verify(run, spec, checker.request(), step.delay)
        if report is None:
            return 75
    print(json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, SyntaxError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
