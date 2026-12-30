"""Local #15 record formats only. Neither format describes a vendor API."""
import json


FORMATS = ("claude-code-placeholder", "alternate-placeholder")


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate field")
    return obj


def encode(fmt, identity, result):
    if fmt == FORMATS[0]:
        return json.dumps(dict(binding=identity, output=result))
    if fmt == FORMATS[1]:
        return json.dumps(["begin", identity]) + "\n" + json.dumps(["end", result])
    raise ValueError("unregistered fixture")


def decode(fmt, wire, permit, seal, invocation):
    """Compare untrusted output with separately supplied host observations."""
    if fmt == FORMATS[0]:
        obj = json.loads(wire, object_pairs_hook=unique)
        if not isinstance(obj, dict) or set(obj) != {"binding", "output"}:
            raise ValueError("unexpected envelope")
        binding, output = obj["binding"], obj["output"]
    elif fmt == FORMATS[1]:
        begin, end = [json.loads(line, object_pairs_hook=unique) for line in wire.splitlines()]
        if not all(isinstance(row, list) and len(row) == 2 and row[0] == kind
                   for row, kind in [(begin, "begin"), (end, "end")]):
            raise ValueError("invalid event order")
        binding, output = begin[1], end[1]
    else:
        raise ValueError("unregistered fixture")
    mode = permit["mode"]
    if mode not in ("A", "B") or (mode == "B" and (not isinstance(invocation, str) or not invocation)):
        raise ValueError("missing role")
    expected = {k: permit[k] for k in ("job_id", "step_id", "attempt_id", "operation_id", "call_id",
                                       "epoch", "contract_ref", "baseline_ref", "public_ref", "mode")}
    expected_output = dict(candidate=seal["candidate_ref"], files=permit["files"],
                           role="direct" if mode == "A" else "delegated")
    if mode == "B":
        expected_output["invocation"] = invocation
    # Exact key sets and JSON types, including bool vs integer. No source, exit,
    # verification, permission, receipt or other authority is taken from a tool.
    if json.dumps([binding, output], sort_keys=True) != json.dumps([expected, expected_output], sort_keys=True):
        raise ValueError("unbound result")
    return binding, output


def variants(permit, written, seal, leader):
    """Construct two projections from the original writer, check against the host."""
    binding = {k: written[k] for k in ("job_id", "step_id", "attempt_id", "operation_id", "call_id",
                                       "epoch", "contract_ref", "baseline_ref", "public_ref")}
    binding["mode"] = "B" if leader else "A"
    result = dict(candidate=written["candidate_ref"], files=seal["changed"],
                  role="delegated" if leader else "direct")
    invocation = None
    if leader:
        invocation = leader["bridge"]["invocation_id"]
        result["invocation"] = invocation
    for fmt in FORMATS:
        wire = encode(fmt, binding, result)
        args = permit, seal, invocation
        identity, output = decode(fmt, wire, *args)
        faults = {
            "absent": "",
            "wrong-call": encode(fmt, dict(binding, call_id="other"), result),
            "old-epoch": encode(fmt, dict(binding, epoch=binding["epoch"] - 1), result),
            "wrong-role": encode(fmt, binding, dict(result, role="reviewer")),
            "extra-file": encode(fmt, binding, dict(result, files=["units.py", "extra.py"])),
            "other-candidate": encode(fmt, binding, dict(result, candidate="other")),
            "success-only": encode(fmt, binding, {"success": True}),
            "claims-live": encode(fmt, dict(binding, source="live"), result),
            "self-verified": encode(fmt, binding, dict(result, verified=True)),
            "receipt": encode(fmt, binding, dict(result, receipt="ok")),
            "duplicate": wire.replace('"epoch":', '"epoch": 0, "epoch":', 1),
        }
        if leader:
            faults["wrong-bridge"] = encode(fmt, binding, dict(result, invocation="other"))
            faults["missing-bridge"] = encode(fmt, binding, {k: v for k, v in result.items() if k != "invocation"})
        if fmt == FORMATS[1]:
            faults["reordered"] = "\n".join(reversed(wire.splitlines()))
        for name, bad in faults.items():
            try:
                decode(fmt, bad, *args)
            except ValueError:
                continue
            raise AssertionError("fixture accepted " + name)
        yield fmt, identity, output, list(faults)
