"""In-memory messages only. No MCP implementation or transport is started."""
import json
import unittest

from inbound_fixture import Control, Denied, Registry, Status


WINDOW = "P0000000001"


def message(tool, args, number=1):
    return dict(jsonrpc="2.0", id=number, method="tools/call", params=dict(name=tool, arguments=args))


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def args(window, key="hold", action="pause", version=1):
    return dict(window=window, job_id="J001", request_id=key, action=action,
                expected_control_version=version)


def control_vectors(window):
    gate = Registry(window)
    _, peer = gate.enroll()
    steps = [("hold", "pause", 1), ("hold", "pause", 1), ("hold", "cancel", 1),
             ("stale", "resume", 1), ("go", "resume", 2), ("hold", "pause", 1),
             ("end", "cancel", 3), ("late", "pause", 4)]
    plans = [gate.check(peer, encode(message("control", args(window, *step), n)))
             for n, step in enumerate(steps)]
    gate.close()
    return plans


def refusals(window):
    """Require an exact, fixed rejection without echoing any input."""
    checks = {}
    gate = Registry(window)
    target = args(window)
    packet = message("control", target)
    data = encode(packet)
    status = encode(message("status", {"window": window}))

    def deny(label, peer, frame, reason):
        try:
            gate.check(peer, frame)
        except Denied as exc:
            assert str(exc) == reason and label not in checks, (label, str(exc))
            checks[label] = reason
        else:
            raise AssertionError("accepted invalid fixture: " + label)

    deny("default", None, data, "closed")
    reader, operator = gate.enroll()
    other = Registry(window)
    _, stranger = other.enroll()
    for label, peer in [("unknown", object()), ("other-registry", stranger), ("session", "pilot"),
                        ("operator-name", "operator"), ("absent", None)]:
        deny(label, peer, data, "identity")
    deny("untrusted-status", stranger, status, "identity")
    deny("reader-control", reader, data, "permission")
    deny("claimed-identity", reader, encode(packet | {"client": "operator"}), "fields")
    for tool in ("submit", "project", "shell", "exec", "switch", "start", "stop", "export",
                 "batch", "rollback", "write_queue", "control;extra", None):
        deny("tool-" + str(tool), operator, encode(message(tool, target)), "tool")
    for name in ("shell", "argv", "command", "env", "cwd", "path", "session", "client", "next", "order"):
        deny("extra-" + name, operator, encode(message("control", target | {name: "untrusted"})), "fields")
    for name in target:
        reduced = {k: v for k, v in target.items() if k != name}
        deny("missing-" + name, operator, encode(message("control", reduced)), "fields")
    rows = {
        "window": ("window", ["P9999999999" if window != "P9999999999" else WINDOW, window + " extra"]),
        "job_id": ("target", ["J002", "J001|extra", "../J001"]),
        "request_id": ("request", ["", "-flag", "a" * 49, "id;extra", "id\nextra", "$()", ["id"]]),
        "action": ("action", ["switch", "pause && extra", "pause\n", {"command": "extra"}]),
        "expected_control_version": ("version", [0, -1, True, 1.0, "1", 2**53, None]),
    }
    for name, (reason, values) in rows.items():
        for n, value in enumerate(values):
            deny(name + str(n), operator, encode(message("control", target | {name: value})), reason)
    deny("query-fields", reader, encode(message("status", {"window": window, "shell": "extra"})), "fields")
    deny("other-window", reader, encode(message("status", {"window": ""})), "window")
    deny("rpc-version", operator, encode(packet | {"jsonrpc": "1.0"}), "method")
    deny("rpc-method", operator, encode(packet | {"method": "other"}), "method")
    deny("rpc-boolean", operator, encode(packet | {"id": True}), "rpc id")
    deny("rpc-notification", operator, encode({k: v for k, v in packet.items() if k != "id"}), "fields")
    deny("batch", operator, encode([packet]), "fields")
    deny("duplicate", operator, data.replace(b'"action":', b'"action":"cancel","action":'), "duplicate field")
    deny("bad-encoding", operator, b"\xff", "format")
    deny("trailing", operator, data + data, "format")
    deny("oversize", operator, data + b" " * 2048, "size")
    gate.close()
    deny("closed-control", operator, data, "closed")
    deny("closed-query", reader, status, "closed")
    gate.enroll()
    deny("prior-operator", operator, data, "identity")
    deny("prior-reader", reader, status, "identity")
    gate.close()
    other.close()
    return checks


class InboundChecks(unittest.TestCase):
    def test_denials(self):
        checks = refusals(WINDOW)
        self.assertTrue({"identity", "closed", "permission", "tool", "action", "fields"} <= set(checks.values()))

    def test_business_identity_is_not_the_rpc_id(self):
        plans = control_vectors(WINDOW)
        self.assertEqual(plans[0], plans[1])
        self.assertEqual(plans[0], plans[5])
        self.assertNotEqual(plans[0], plans[2])
        self.assertIsInstance(plans[0], Control)
        self.assertEqual(plans[0].request()["session"], "pilot")

    def test_only_a_bounded_projection_is_returned(self):
        gate = Registry(WINDOW)
        for peer in gate.enroll():
            query = gate.check(peer, encode(message("status", {"window": WINDOW})))
            self.assertIsInstance(query, Status)
            source = dict(window=WINDOW, book=dict(seq=3, jobs={"private": 1}), open=True, card="internal")
            self.assertEqual(query.project(source), dict(open=True, seq=3))
            with self.assertRaisesRegex(Denied, "window"):
                query.project(source | {"window": "other"})
            with self.assertRaisesRegex(Denied, "snapshot"):
                query.project(source | {"open": "yes"})

    def test_same_rpc_id_does_not_replace_required_business_fields(self):
        gate = Registry(WINDOW)
        _, peer = gate.enroll()
        request = args(WINDOW)
        packet = encode(message("control", request))
        self.assertEqual(gate.check(peer, packet), Control(**request))
        del request["request_id"]
        with self.assertRaisesRegex(Denied, "fields"):
            gate.check(peer, encode(message("control", request)))
        with self.assertRaisesRegex(Denied, "already enrolled"):
            gate.enroll()
