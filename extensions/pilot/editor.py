from pathlib import Path
import runpy
import signal
import sys

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent))
import author

buddy = author.buddy
INSTRUCTIONS = author.INSTRUCTIONS + (
    ' For both Read and Edit, set file_path to the literal relative path "units.py". '
    'Never construct or guess an absolute path. '
    'Wait for Read to succeed before Edit. Stop on tool error.'
)


class Meter(buddy.Meter):
    def __init__(self, grant, proof):
        super().__init__(grant, proof)
        self.target = str(grant.repo / "units.py")
        self.tools = proof["tools_used"] = []
        self.calls = {}

    def observe(self, event):
        super().observe(event)
        message = event.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            return
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use":
                name, args = block.get("name"), block.get("input")
                path = args.get("file_path") if isinstance(args, dict) else None
                target = "relative" if path == "units.py" else "absolute_same" if path == self.target else "other"
                tool = name if name in ("Read", "Edit", "Write") else "other"
                row = dict(tool=tool, target=target, outcome="unknown")
                self.tools.append(row)
                key = block.get("id")
                if isinstance(key, str) and key:
                    self.calls[key] = row
            elif block.get("type") == "tool_result":
                key = block.get("tool_use_id")
                error = block.get("is_error", False)
                if isinstance(key, str) and key in self.calls and type(error) is bool:
                    self.calls.pop(key)["outcome"] = "error" if error else "ok"


if __name__ == "__main__":
    if sys.argv[2:] == ["delegate"]:
        author.HERE = HERE
        author.rack.wrapper = author.bind
        runpy.run_path(str(HERE.with_name("delegate.py")), run_name="__main__")
    else:
        author.INSTRUCTIONS = INSTRUCTIONS
        buddy.BRIDGE_FLAGS += ("--system-prompt",)
        buddy.Meter = Meter
        buddy.supervise = author.write
        signal.signal(signal.SIGTERM, author.cancel)
        signal.signal(signal.SIGINT, author.cancel)
        try:
            sys.stdout.buffer.write(buddy.main())
        except Exception as exc:
            print(buddy.reason(exc), file=sys.stderr)
            sys.exit(1)
