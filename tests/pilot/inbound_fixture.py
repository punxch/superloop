"""Strict subset for #14 test vectors only. No transport, queue, CLI or process access."""
import json
import re
from typing import NamedTuple


class Denied(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Denied(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate field")
        result[key] = value
    return result


def fields(obj, *keys):
    require(type(obj) is dict and obj.keys() == set(keys), "fields")


class Status(NamedTuple):
    window: str

    def project(self, committed):
        require(committed["window"] == self.window, "window")
        # No free text, task data, session, paths, credentials or receipts.
        seq = committed["book"]["seq"]
        opened = committed["open"]
        require(type(seq) is int and seq >= 0 and type(opened) is bool, "snapshot")
        return {"open": opened, "seq": seq}


class Control(NamedTuple):
    window: str
    request_id: str
    job_id: str
    expected_control_version: int
    action: str

    def request(self):
        return dict(protocol_version=1, window=self.window, session="pilot", request_id=self.request_id,
                    op=dict(type="control", job_id=self.job_id, action=self.action,
                            expected_control_version=self.expected_control_version))


class Registry:
    """Opaque test handles stand in for an authenticated peer, never an assertion in the request."""

    def __init__(self, window):
        require(re.fullmatch(r"P[A-Za-z0-9]{10}", window), "window")
        self.window = window
        self.close()

    def enroll(self):
        require(self.reader is None, "already enrolled")
        self.reader, self.operator = object(), object()
        return self.reader, self.operator

    def close(self):
        self.reader = self.operator = None

    def check(self, peer, data):
        require(self.reader is not None, "closed")
        require(peer is self.reader or peer is self.operator, "identity")
        require(type(data) is bytes and 0 < len(data) <= 2048, "size")
        try:
            msg = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        except Denied:
            raise
        except (ValueError, RecursionError):
            raise Denied("format") from None
        fields(msg, "jsonrpc", "id", "method", "params")
        require(msg["jsonrpc"] == "2.0" and msg["method"] == "tools/call", "method")
        # Transport ids only correlate test exchanges. They never occupy a business request id.
        require(type(msg["id"]) is int and 0 <= msg["id"] < 2**53, "rpc id")
        params = msg["params"]
        fields(params, "name", "arguments")
        name, args = params["name"], params["arguments"]
        require(name in ("status", "control"), "tool")
        if name == "status":
            fields(args, "window")
            require(args["window"] == self.window, "window")
            return Status(self.window)
        require(peer is self.operator, "permission")
        fields(args, "window", "request_id", "job_id", "expected_control_version", "action")
        require(args["window"] == self.window, "window")
        key = args["request_id"]
        require(type(key) is str and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,47}", key), "request")
        require(args["job_id"] == "J001", "target")
        version = args["expected_control_version"]
        require(type(version) is int and 1 <= version < 2**53, "version")
        require(args["action"] in ("pause", "resume", "cancel"), "action")
        return Control(**args)
