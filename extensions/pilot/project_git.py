import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "phase3-25"))
import project

project_keys = project.keys


def keys(alias):
    return {**project_keys(alias), str(HERE): project.sha(HERE.read_bytes())}


def git(repo, *args):
    env = dict(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_CEILING_DIRECTORIES=str(repo.resolve().parent),
               HOME="/var/empty", PATH="/usr/bin:/bin")
    return subprocess.run(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                          env=env, cwd=repo, capture_output=True, check=True, timeout=20).stdout


project.keys = keys
project.git = git

if __name__ == "__main__":
    print(json.dumps(project.main(), allow_nan=False))
