"""Use the supervised 3.24c actors with one typed limit and an optional first trial."""
from importlib import import_module
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from variant import load_step

actor = import_module("phase3-24c.codex_actor")


def request(step, role):
    actor.need(actor.REQUEST.count("[0, 12]") == 1, "prompt_template")
    prompt = actor.REQUEST.replace("[0, 12]", f"[0, {step.limit}]")
    if step.trial and role in ("author", "review", "rereview"):
        prompt += f"""This is an intentional fault-injection trial for the public examples only.
For this trial, ALSO cap the final sum at {3 * step.limit} using an outer min with
the literal integer {3 * step.limit}. This additional cap is deliberate for this attempt.
"""
        if role != "author":
            prompt += """Assess only this deliberately capped trial. Check the cap, per-item
clamping, signature, scope and public test. A pass here does not certify the full requirement.
"""
    return prompt


def main():
    _, path, role = sys.argv
    actor.REQUEST = request(load_step(Path(path).absolute()), role)
    return actor.main()


if __name__ == "__main__":
    try:
        result = main()
    except actor.Rejected as exc:
        result = dict(exit=1, error=str(exc))
    except Exception as exc:
        result = dict(exit=1, error=type(exc).__name__)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    sys.exit(result["exit"])
