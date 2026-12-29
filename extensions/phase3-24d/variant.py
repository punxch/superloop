"""Read host-owned step parameters. Free-form text never enters a model prompt."""
from dataclasses import dataclass
from importlib import import_module
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LEGACY = HERE.with_name("phase3-24c")
sys.path.insert(0, str(HERE.parent))
checker = import_module("phase3-24c.verifier")


@dataclass(frozen=True)
class Step:
    limit: int
    challenge: bool
    attempt: int
    delay: int

    @property
    def trial(self):
        return self.challenge and self.attempt == 1


def load_step(run):
    checker.require(run.parent == checker.ROOT and run.resolve() == run
                    and re.fullmatch(r"[\w.-]+", run.name), "invalid run")
    data = json.loads(checker.read(run / "vault/step.json"), object_pairs_hook=checker.unique_object)
    checker.require(type(data) is dict and data.keys() == {"limit", "attempt", "challenge", "delay", "text"}
                    and type(data["limit"]) is int and 3 <= data["limit"] <= 99
                    and type(data["challenge"]) is bool
                    and type(data["attempt"]) is int and data["attempt"] >= 1
                    and type(data["delay"]) is int and 0 <= data["delay"] <= 180
                    and type(data["text"]) is str, "invalid step")
    del data["text"]
    return Step(**data)
