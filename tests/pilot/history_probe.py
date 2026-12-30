"""#7 offline history verifier, isolated node worker and fault writer."""

from hashlib import sha256
import json
import os
import re
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from peer_probe import append_file, encode, successor, valid


class Invalid(Exception):
    pass


class Conflict(Exception):
    pass


def valid_binding(value):
    return (isinstance(value, dict)
            and set(value) == {"installation", "generation", "node", "token"}
            and isinstance(value["installation"], str)
            and re.fullmatch(r"[0-9a-f]{32}", value["installation"]) is not None
            and type(value["generation"]) is int and value["generation"] > 0
            and isinstance(value["node"], str)
            and re.fullmatch(r"[0-9a-f]{32}", value["node"]) is not None
            and isinstance(value["token"], str)
            and re.fullmatch(r"[0-9a-f]{64}", value["token"]) is not None)


def binding_digest(value):
    return sha256(encode(value)).hexdigest()


def read_json(path):
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise Invalid from error
    try:
        value = json.loads(raw)
    except (ValueError, TypeError) as error:
        raise Invalid from error
    if encode(value) != raw:
        raise Invalid
    return value


def read_history(folder):
    if not folder.is_dir():
        raise Invalid
    entries = list(folder.iterdir())
    if not entries:
        raise Invalid
    if {item.name for item in entries} != {str(i) for i in range(1, len(entries) + 1)}:
        raise Invalid
    rows = []
    for seq in range(1, len(entries) + 1):
        path = folder / str(seq)
        if path.is_symlink() or not path.is_file():
            raise Invalid
        try:
            raw = path.read_bytes()
            row = json.loads(raw)
        except (OSError, ValueError, TypeError) as error:
            raise Invalid from error
        if not valid(row) or row["sequence"] != seq or raw != encode(row):
            raise Invalid
        rows.append(row)
    return rows


def validate_chain(rows, registration, handovers, *, strict_certs=True):
    if not rows:
        raise Invalid
    first = rows[0]
    if (first["sequence"] != 1 or first["generation"] != 1
            or first["installation"] != registration["installation"]):
        raise Invalid
    active = registration
    active_digest = binding_digest(active)
    if handovers.exists():
        if not handovers.is_dir():
            raise Invalid
        entries = list(handovers.iterdir())
        if any(item.is_symlink() or not item.is_file() for item in entries):
            raise Invalid
        cert_names = {item.name for item in entries}
    else:
        cert_names = set()
    expected = set()
    certs = {}
    for index in range(1, len(rows)):
        previous, current = rows[index - 1], rows[index]
        if not successor(previous, current):
            raise Invalid
        if current["installation"] != registration["installation"]:
            raise Invalid
        name = str(current["sequence"])
        if current["generation"] == previous["generation"]:
            if strict_certs and name in cert_names:
                raise Invalid
            continue
        if name not in cert_names:
            raise Invalid
        expected.add(name)
        cert = read_json(handovers / name)
        if (not isinstance(cert, dict)
                or set(cert) != {"installation", "sequence", "generation", "predecessor",
                                 "previous_node", "previous_binding", "new_binding"}):
            raise Conflict
        if (cert["installation"] != registration["installation"]
                or cert["sequence"] != current["sequence"]
                or cert["generation"] != current["generation"]
                or cert["predecessor"] != previous["digest"]
                or cert["previous_node"] != active["node"]
                or cert["previous_binding"] != active_digest):
            raise Conflict
        replacement = cert["new_binding"]
        if (not valid_binding(replacement)
                or replacement["installation"] != registration["installation"]
                or replacement["generation"] != current["generation"]
                or replacement["node"] == active["node"]):
            raise Conflict
        certs[current["sequence"]] = cert
        active = replacement
        active_digest = binding_digest(active)
    if strict_certs and cert_names != expected:
        raise Invalid
    prefixes = []
    digest = sha256()
    digest.update(encode(registration))
    for row in rows:
        digest.update(encode(row))
        cert = certs.get(row["sequence"])
        if cert is not None:
            digest.update(encode(cert))
        prefixes.append(digest.hexdigest())
    return dict(rows=rows, prefixes=prefixes, active=active,
                active_digest=active_digest, held=rows[-1]["held"])


def tree_digest(root):
    digest = sha256()
    paths = [root, *sorted(root.rglob("*"))]
    for path in paths:
        stat = path.lstat()
        if path.is_symlink():
            raise Invalid
        digest.update(str(path.relative_to(root)).encode())
        digest.update(repr((stat.st_ino, stat.st_mtime_ns, stat.st_mode)).encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


def verify():
    cwd = Path.cwd()
    registration = None
    local_inst = None
    try:
        candidate = read_json(cwd / "registration.json")
        if valid_binding(candidate) and candidate["generation"] == 1:
            registration = candidate
            local_inst = candidate["installation"]
    except (Invalid, OSError, ValueError):
        pass
    local_binding = None
    try:
        candidate = read_json(cwd / "node/binding.json")
        if valid_binding(candidate):
            local_binding = binding_digest(candidate)
    except (Invalid, OSError, ValueError):
        pass
    nonce = secrets.token_hex(24)
    challenge = dict(nonce=nonce, installation=local_inst, binding=local_binding)
    sys.stdout.buffer.write(encode(challenge))
    sys.stdout.buffer.flush()
    wire = sys.stdin.buffer.read(65536)
    try:
        before = tree_digest(cwd)
    except (Invalid, OSError):
        before = None
    result = "unknown"
    held = False
    head_valid = False
    try:
        if not wire:
            raise Invalid
        reply = json.loads(wire)
        if (not isinstance(reply, dict) or set(reply) != {"nonce", "installation", "head"}
                or encode(reply) != wire or reply["nonce"] != nonce
                or not isinstance(reply["installation"], str)
                or re.fullmatch(r"[0-9a-f]{32}", reply["installation"]) is None
                or (local_inst is not None and reply["installation"] != local_inst)):
            raise Invalid
        head = reply["head"]
        if (not isinstance(head, dict)
                or set(head) != {"installation", "sequence", "chain_digest", "prefixes",
                                 "generation", "binding_digest", "held"}
                or head["installation"] != reply["installation"]
                or type(head["sequence"]) is not int or head["sequence"] < 1
                or type(head["generation"]) is not int or head["generation"] < 1
                or type(head["held"]) is not bool
                or not isinstance(head["chain_digest"], str)
                or re.fullmatch(r"[0-9a-f]{64}", head["chain_digest"]) is None
                or not isinstance(head["binding_digest"], str)
                or re.fullmatch(r"[0-9a-f]{64}", head["binding_digest"]) is None
                or not isinstance(head["prefixes"], list)
                or len(head["prefixes"]) != head["sequence"]
                or any(not isinstance(item, str)
                       or re.fullmatch(r"[0-9a-f]{64}", item) is None
                       for item in head["prefixes"])
                or head["prefixes"][-1] != head["chain_digest"]
                or len(set(head["prefixes"])) != len(head["prefixes"])):
            raise Invalid
        head_valid = True
        held = head["held"]
        if registration is None:
            raise Invalid
        chains = {}
        histories = {}
        for name, folder in (("node", cwd / "node/history"),
                             ("independent", cwd / "independent/history"),
                             ("client", cwd / "client/history")):
            histories[name] = read_history(folder)
        longest_chain = max(len(rows) for rows in histories.values())
        for name, rows in histories.items():
            chains[name] = validate_chain(rows, registration, cwd / "handovers",
                                          strict_certs=len(rows) == longest_chain)
        held = held or any(item["held"] for item in chains.values())
        node_binding = read_json(cwd / "node/binding.json")
        if not valid_binding(node_binding):
            raise Invalid
        if (node_binding != chains["node"]["active"]
                or binding_digest(node_binding) != chains["node"]["active_digest"]):
            raise Conflict
        names = list(chains)

        def prefix(left, right):
            return len(left) <= len(right) and left == right[:len(left)]

        for i, left_name in enumerate(names):
            for right_name in names[i + 1:]:
                left = chains[left_name]["rows"]
                right = chains[right_name]["rows"]
                if not (prefix(left, right) or prefix(right, left)):
                    raise Conflict
        for info in chains.values():
            length = len(info["rows"])
            if length > head["sequence"] or info["prefixes"][-1] != head["prefixes"][length - 1]:
                raise Conflict
        longest = max(len(info["rows"]) for info in chains.values())
        if longest < head["sequence"]:
            result = "stale"
        elif longest > head["sequence"]:
            result = "conflict"
        elif any(len(info["rows"]) != head["sequence"] for info in chains.values()):
            result = "stale"
        else:
            node = chains["node"]
            if (node["active_digest"] != head["binding_digest"]
                    or node["active"]["generation"] != head["generation"]
                    or node["rows"][-1]["generation"] != head["generation"]):
                raise Conflict
            result = "current"
        if before is None or tree_digest(cwd) != before:
            result = "unknown"
    except Conflict:
        result = "unknown" if not head_valid else "conflict"
        if not head_valid:
            held = True
    except (Invalid, OSError, ValueError, KeyError, TypeError):
        result = "unknown"
        if not head_valid:
            held = True
    if result != "current":
        held = True
    sys.stdout.buffer.write(encode(dict(nonce=nonce, result=result, held=bool(held))))


def worker():
    config = json.loads(sys.stdin.buffer.readline())
    sys.stdout.buffer.write(b"ready\n")
    sys.stdout.buffer.flush()
    if sys.stdin.buffer.readline() != b"go\n":
        raise SystemExit("missing barrier")
    if config.get("offline"):
        os._exit(76)
    cwd = Path.cwd()
    try:
        registration = read_json(cwd / "registration.json")
        binding = read_json(cwd / "node/binding.json")
        if not valid_binding(registration) or not valid_binding(binding):
            os._exit(78)
    except (Invalid, OSError, ValueError):
        os._exit(78)
    nonce = config.get("nonce") or secrets.token_hex(24)
    proposal = dict(nonce=nonce, installation=registration["installation"], binding=binding,
                    old=config["old"], new=config["new"])
    if config.get("next_binding") is not None:
        proposal["next_binding"] = config["next_binding"]
    prefix_digest = ""
    try:
        if registration["generation"] != 1:
            raise Invalid
        histories = {}
        for name in ("node", "independent", "client"):
            histories[name] = read_history(cwd / name / "history")
        rows = histories["node"]
        if histories["independent"] != rows or histories["client"] != rows:
            raise Invalid
        chains = {}
        for name, chain_rows in histories.items():
            chains[name] = validate_chain(chain_rows, registration, cwd / "handovers",
                                          strict_certs=True)
        if (binding != chains["node"]["active"]
                or binding_digest(binding) != chains["node"]["active_digest"]):
            raise Invalid
        if any(info["active"] != chains["node"]["active"]
               or info["prefixes"] != chains["node"]["prefixes"]
               or info["held"] for info in chains.values()):
            raise Invalid
        old = proposal["old"]
        seq = old["sequence"]
        # Require the head sequence to reject shorter old values that hide a suffix.
        if type(seq) is not int or seq != len(rows) or rows[-1] != old:
            raise Invalid
        prefix_digest = chains["node"]["prefixes"][-1]
    except (Invalid, Conflict, OSError, ValueError, KeyError, TypeError, IndexError):
        prefix_digest = ""
    proposal["prefix_digest"] = prefix_digest
    sys.stdout.buffer.write(encode(proposal))
    sys.stdout.buffer.flush()
    line = sys.stdin.buffer.readline()
    if not line:
        os._exit(77)
    try:
        reply = json.loads(line)
        if reply.get("nonce") != nonce:
            os._exit(79)
    except (ValueError, TypeError):
        os._exit(79)


def writer():
    request = json.loads(sys.stdin.buffer.readline())
    root = HERE.resolve()

    def inside(value):
        path = Path(value).resolve()
        return path.is_relative_to(root) and path != root

    if request.get("mode") == "copy":
        source = Path(request["source"]).resolve()
        target = Path(request["target"]).resolve()
        if not inside(source) or not inside(target) or target.is_relative_to(source):
            raise SystemExit(80)
        files = sorted((path for path in source.rglob("*") if path.is_file()),
                       key=lambda path: path.relative_to(source).as_posix())
        if not files:
            raise SystemExit(80)
        for path in files:
            relative = path.relative_to(source)
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            raw = path.read_bytes()
            if request.get("cut") == "mid-file" and relative.as_posix() == request.get("cut_name"):
                append_file(destination, raw[:len(raw) // 2] if len(raw) > 1 else raw[:1])
                os._exit(81)
            append_file(destination, raw)
        if request.get("cut") == "mid-file":
            raise SystemExit(82)
        return
    if request.get("mode") == "write-half":
        site = Path(request["target"]).resolve()
        relative = Path(request["path"])
        if not inside(site) or relative.is_absolute() or ".." in relative.parts:
            raise SystemExit(80)
        raw = bytes.fromhex(request["raw_hex"])
        destination = site / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        append_file(destination, raw[:len(raw) // 2] if len(raw) > 1 else raw[:1])
        os._exit(83)
    raise SystemExit(80)


if __name__ == "__main__":
    if (not __debug__ or HERE.parent != Path("/private/tmp")
            or not HERE.name.startswith("offline-history-")):
        raise SystemExit("isolated fixture required")
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if mode == "verify":
        verify()
    elif mode == "worker":
        worker()
    elif mode == "writer":
        writer()
    else:
        raise SystemExit("invalid mode")
