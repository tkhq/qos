"""Run python3 -I generate_key_table.py > key_table.json from this directory."""

import base64
import json
from pathlib import Path


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def cj(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def table_entry(kind, node, key_id, key):
    digest = key_id.split(":", 1)[1]
    encoded = key.hex() if kind == "p256LegacyKey" else b64u(key)
    return {"id": {"id": digest, "type": node}, "key": encoded, "type": kind}


vectors = json.loads((Path(__file__).resolve().parents[3] / "qos_key_set/vectors.json").read_text())
legacy = vectors["p256_key_id"]
p256_text = legacy["key_id_text"]
p256_pub = bytes.fromhex(legacy["public_key"])


def key_record(entry):
    return entry["key_id_text"], bytes.fromhex(entry["public_key_record"])


quorum_text, quorum_record = key_record(vectors["signing_keys"]["quorum"])
ephemeral_text, ephemeral_record = key_record(vectors["signing_keys"]["ephemeral"])
kem_text, kem_record = key_record(vectors["one_time_target_key"])

# The legacy key is the quorum key. The two signing keys stand in for operators.
e_quorum = table_entry("coseKey", "mlDsa87KeyId", quorum_text, quorum_record)
e_ephemeral = table_entry("coseKey", "mlDsa87KeyId", ephemeral_text, ephemeral_record)
e_p256 = table_entry("p256LegacyKey", "p256KeyId", p256_text, p256_pub)
entries = sorted([e_quorum, e_ephemeral, e_p256], key=lambda e: e["id"]["id"].encode())
ids = [p256_text, quorum_text, ephemeral_text]
table = cj(entries)

def replaced(old, new):
    return [new if e is old else e for e in entries]

def changed(old, **members):
    e = json.loads(cj(old))
    e.update(members)
    return replaced(old, e)

def reject(reason, t, reject_ids=ids, quorum=p256_text):
    return {"reason": reason, "table": t if isinstance(t, str) else cj(t), "ids": reject_ids, "quorum_key_id": quorum}

assert base64.urlsafe_b64encode(quorum_record).decode().endswith("=")
dup_member = table.replace('"type":"coseKey"}', '"type":"coseKey","type":"coseKey"}', 1)
assert dup_member != table
kem_entry = table_entry("coseKey", "mlKem1024P384KeyId", kem_text, kem_record)
p256_as_cose = table_entry("coseKey", "p256KeyId", p256_text, p256_pub)
key_table_rejects = [
    reject("entry with an unknown member", changed(e_quorum, note="x")),
    reject("entry with an unknown type", changed(e_quorum, type="jwk")),
    reject("entries not sorted by id text", list(reversed(entries))),
    reject("duplicate entry", sorted(entries + [e_quorum], key=lambda e: e["id"]["id"].encode())),
    reject("id node with an extra member", changed(e_quorum, id=dict(e_quorum["id"], x=1))),
    reject("bare string id", changed(e_quorum, id=e_quorum["id"]["id"])),
    reject("key with base64url padding", changed(e_quorum, key=base64.urlsafe_b64encode(quorum_record).decode())),
    reject("p256LegacyKey key in base64url instead of hex", changed(e_p256, key=b64u(p256_pub))),
    reject("key is not a strict key record (trailing byte)", changed(e_quorum, key=b64u(quorum_record + b"\x00"))),
    reject("coseKey entry with a p256KeyId", replaced(e_p256, p256_as_cose)),
    reject("coseKey entry with an mlKem1024P384KeyId", sorted(entries + [kem_entry], key=lambda e: e["id"]["id"].encode()),
           ids + [kem_text]),
    reject("p256LegacyKey entry for an id that is not the quorum key id", entries, quorum=quorum_text),
    reject("p256LegacyKey key not 130 bytes", changed(e_p256, key=p256_pub[:-1].hex())),
    reject("id node differs from the id computed from the key",
           [e if e not in (e_quorum, e_ephemeral) else dict(e, key=(e_ephemeral if e is e_quorum else e_quorum)["key"]) for e in entries]),
    reject("entry that no manifest id refers to", entries, [p256_text, quorum_text]),
    reject("manifest id with no entry", [e for e in entries if e is not e_ephemeral]),
    reject("duplicate JSON member name", dup_member),
]

print(json.dumps({
    "quorum_key_id": p256_text,
    "ids": ids,
    "table": table,
    "rejects": key_table_rejects,
}, indent=1))
