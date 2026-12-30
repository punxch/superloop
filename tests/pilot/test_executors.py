"""Offline-only records, no history, installed CLI or external process required."""
import unittest

from executor_fixture import FORMATS, decode, encode, variants


class Executors(unittest.TestCase):
    def setUp(self):
        self.binding = dict(job_id="job", step_id="s", attempt_id="try", operation_id="op",
                            call_id="call", epoch=1, contract_ref="frozen", baseline_ref="base",
                            public_ref="public")
        self.permit = dict(self.binding, mode="A", files=["units.py"])
        self.seal = dict(changed=["units.py"], candidate_ref="sealed")
        self.written = dict(self.binding, candidate_ref="sealed")
        self.result = dict(candidate="sealed", files=["units.py"], role="direct")

    def test_two_codecs_and_both_roles(self):
        for mode, leader, counts in (("A", None, [11, 12]),
                                     ("B", {"bridge": {"invocation_id": "delegation"}}, [13, 14])):
            results = list(variants(self.permit | {"mode": mode}, self.written, self.seal, leader))
            self.assertEqual(tuple(x[0] for x in results), FORMATS)
            self.assertEqual([len(x[3]) for x in results], counts)
            self.assertEqual(results[0][1:3], results[1][1:3])

    def test_no_fallback_or_sender_supplied_privilege(self):
        for fmt in FORMATS:
            valid = encode(fmt, dict(self.binding, mode="A"), self.result)
            for other in ("unregistered", *FORMATS):
                if other != fmt:
                    with self.assertRaises(ValueError):
                        decode(other, valid, self.permit, self.seal, None)
            for change in (dict(mode="B"), dict(epoch=True), dict(contract_ref="changed"),
                           dict(permit=True), dict(step_id="different"), dict(attempt_id="old")):
                with self.assertRaises(ValueError):
                    wire = encode(fmt, dict(self.binding, mode="A") | change, self.result)
                    decode(fmt, wire, self.permit, self.seal, None)

    def test_writer_cannot_replace_host_evidence(self):
        for fmt in FORMATS:
            binding = dict(self.binding, mode="B")
            result = dict(self.result, role="delegated", invocation="bridge")
            permit = self.permit | {"mode": "B"}
            wire = encode(fmt, binding, result)
            with self.assertRaises(ValueError):
                decode(fmt, wire, permit, self.seal, None)
            with self.assertRaises(ValueError):
                decode(fmt, wire, permit, self.seal | {"candidate_ref": "changed"}, "bridge")
            with self.assertRaises(ValueError):
                decode(fmt, wire, permit | {"files": ["different.py"]}, self.seal, "bridge")
            for field in ("writer_closed", "usage", "grant", "status", "receipt"):
                with self.assertRaises(ValueError):
                    decode(fmt, encode(fmt, binding, result | {field: True}), permit, self.seal, "bridge")
