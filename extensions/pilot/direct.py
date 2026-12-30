"""A pilot steps keep the existing model adapter and supervise the local writer separately."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    if sys.argv[2:] == ["write"]:
        sys.path.insert(0, str(HERE))
        import direct_writer
        direct_writer.main()
    elif sys.argv[2:] in (["scope"], ["author"], ["review"], ["rereview"]):
        runpy.run_path(str(HERE.parent / "phase3-24d/codex_actor.py"), run_name="__main__")
    else:
        sys.exit("unsupported direct action")
