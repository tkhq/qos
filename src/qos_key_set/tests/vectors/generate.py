#!/usr/bin/env python3
"""Regenerates vectors.json with OpenSSL (4.1.0 or later), Python's standard library and
the cryptography package.

Run from this directory: python3 -I generate.py <openssl binary> > ../../vectors.json
"""
import base64, hashlib, hmac, json, subprocess, sys, tempfile, os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OPENSSL = sys.argv[1]

ALG_ML_DSA_87 = -50
ALG_ML_KEM_1024_P384 = -65538
ALG_RETIRED_ML_KEM_1024 = -65537
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
ALG_P256 = -65540
TYP = "application/qos-sig"


class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


class Raw:
    """Bytes that are already one deterministic CBOR data item."""

    def __init__(self, data):
        self.data = data


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def cbor(v):
    """Deterministic CBOR (RFC 8949 section 4.2.1) of the few types the vectors use."""
    if isinstance(v, Raw):
        return v.data
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        raise TypeError("bool")
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        items = sorted((cbor(k), cbor(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        return head(6, v.tag) + cbor(v.value)
    raise TypeError(type(v))


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cj(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def sha(b):
    return hashlib.sha256(b).digest()


def run(*args, stdin=None):
    return subprocess.run([OPENSSL, *args], input=stdin, check=True, capture_output=True).stdout


def path(name):
    return os.path.join(TMP, name)


def derive(seed, label):
    prk = hmac.new(b"qos_key_set/v1", seed, hashlib.sha512).digest()
    info = b"qos_key_set/v1/info" + len(label).to_bytes(4, "big") + label
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


def keygen(alg, seed, name, pub_len):
    run("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed.hex(), "-out", path(name))
    return run("pkey", "-in", path(name), "-pubout", "-outform", "DER")[-pub_len:]


def sign(key, data):
    with open(path("in"), "wb") as f:
        f.write(data)
    return run("pkeyutl", "-sign", "-rawin", "-inkey", path(key), "-in", path("in"), "-pkeyopt", "deterministic:1")


def cose_key(alg, pub):
    return {1: 7, 3: alg, -1: pub}


def public_key_record(alg, pub):
    return {0: 1, 1: cose_key(alg, pub)}


def key_id(alg, pub):
    return {0: 2, 1: alg, 2: sha(cbor(cose_key(alg, pub)))}


TEXT_NAME = {ALG_ML_DSA_87: "ml-dsa-87", ALG_ML_KEM_1024_P384: "ml-kem-1024-p384", ALG_P256: "p256"}


def text_id(kid):
    return TEXT_NAME[kid[1]] + ":" + b64u(kid[2])


def key_vector(alg, pub):
    kid = key_id(alg, pub)
    return {
        "public_key": pub.hex(),
        "cose_key": cbor(cose_key(alg, pub)).hex(),
        "digest": kid[2].hex(),
        "public_key_record": cbor(public_key_record(alg, pub)).hex(),
        "key_id": cbor(kid).hex(),
        "key_id_text": text_id(kid),
    }


def context(label):
    return {0: 6, 1: label}


def protected_header(pub):
    return {1: ALG_ML_DSA_87, 4: key_id(ALG_ML_DSA_87, pub)[2], 16: TYP}


def cose_sign(key, pub, ctx, msg):
    protected = cbor(protected_header(pub))
    aad = cbor(context(ctx))
    to_sign = cbor(["Signature1", protected, aad, msg])
    sig = sign(key, to_sign)
    assert len(sig) == 4627
    MLDSA87PublicKey.from_public_bytes(pub).verify(sig, to_sign)
    record = {0: 5, 1: Tag(18, [protected, {}, None, sig])}
    return protected, aad, to_sign, sig, record


def p384_scalar(seed):
    """RandomScalar of draft-irtf-cfrg-concrete-hybrid-kems for one 48-byte draw."""
    scalar = int.from_bytes(seed, "big")
    assert 0 < scalar < P384_ORDER
    return ec.derive_private_key(scalar, ec.SECP384R1())


def uncompressed_point(key):
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def kem_keygen(seed, name):
    """MLKEM1024-P384 key pair from its 32-byte seed; returns the 1665-byte public key."""
    expanded = hashlib.shake_256(seed).digest(64 + 48)
    pq_pub = keygen("ML-KEM-1024", expanded[:64], name, 1568)
    return pq_pub + uncompressed_point(p384_scalar(expanded[64:]))


def kem_encap(name, pub, randomness):
    """MLKEM1024-P384 encapsulation with 32 bytes of ML-KEM randomness, then a 48-byte P-384
    scalar. Returns (enc, shared_secret)."""
    run("pkey", "-in", path(name), "-pubout", "-out", path(name + ".pub"))
    run("pkeyutl", "-encap", "-pubin", "-inkey", path(name + ".pub"), "-pkeyopt", "hexikme:" + randomness[:32].hex(),
        "-out", path("enc"), "-secret", path("ss"))
    with open(path("enc"), "rb") as f:
        ct_pq = f.read()
    with open(path("ss"), "rb") as f:
        ss_pq = f.read()
    ek_t = pub[1568:]
    sk_e = p384_scalar(randomness[32:80])
    ct_t = uncompressed_point(sk_e)
    ss_t = sk_e.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ek_t))
    return ct_pq + ct_t, hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + b"MLKEM1024-P384").digest()


def labeled_extract(suite, salt, label, ikm):
    return hmac.new(salt, b"HPKE-v1" + suite + label + ikm, hashlib.sha384).digest()


def labeled_expand(suite, prk, label, info, length):
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    return hmac.new(prk, info + b"\x01", hashlib.sha384).digest()[:length]


def hpke_seal(shared_secret, info, aad, plaintext):
    suite = b"HPKE" + (0x0051).to_bytes(2, "big") + (2).to_bytes(2, "big") + (2).to_bytes(2, "big")
    psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite, b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(suite, shared_secret, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", ctx, 32)
    nonce = labeled_expand(suite, secret, b"base_nonce", ctx, 12)
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def p256_point(label):
    return uncompressed_point(ec.derive_private_key(int.from_bytes(sha(label), "big"), ec.SECP256R1()))


def pcr_vector(domain, binding, ephemeral_key_ids):
    data = cj({"domain": domain, "ephemeralPublicKey": ephemeral_key_ids.hex(), "manifestHash": binding.hex()})
    commitment = hashlib.sha384(data.encode()).digest()
    return {
        "domain": domain,
        "input": data,
        "commitment": commitment.hex(),
        "pcr": hashlib.sha384(bytes(48) + commitment).hexdigest(),
    }


def table_entry(kind, alg_node, kid, key):
    return {"id": {"id": b64u(kid[2]), "type": alg_node}, "key": b64u(key), "type": kind}


with tempfile.TemporaryDirectory() as TMP:
    seed = bytes(range(32))
    labels = ["qos_key_set/v1/quorum/ml-dsa-87", "qos_key_set/v1/ephemeral/ml-dsa-87", "qos_key_set/v1/operator/ml-dsa-87"]
    derivation = [{"label": l, "output": derive(seed, l.encode()).hex()} for l in labels]

    quorum_pub = keygen("ML-DSA-87", derive(seed, labels[0].encode()), "quorum", 2592)
    ephemeral_pub = keygen("ML-DSA-87", derive(seed, labels[1].encode()), "ephemeral", 2592)
    quorum_kid = key_id(ALG_ML_DSA_87, quorum_pub)
    ephemeral_kid = key_id(ALG_ML_DSA_87, ephemeral_pub)

    kem_seed = bytes(range(0x40, 0x60))
    kem_pub = kem_keygen(kem_seed, "kem")
    assert len(kem_pub) == 1665
    kem_kid = key_id(ALG_ML_KEM_1024_P384, kem_pub)
    target_key = key_vector(ALG_ML_KEM_1024_P384, kem_pub)
    target_key.update({"seed": kem_seed.hex()})

    # Legacy P-256 key: encryption point, then signing point (qos_p256 encoding).
    p256_pub = p256_point(b"qos_key_set test p256 encryption key") + p256_point(b"qos_key_set test p256 signing key")
    assert len(p256_pub) == 130
    p256_kid = {0: 3, 1: ALG_P256, 2: sha(p256_pub)}

    message = b"qos_key_set test message 001"
    sig_ctx = "qos/key-forward-auth/v1"
    protected, external_aad, sig_structure, sig_bytes, sig_record = cose_sign("quorum", quorum_pub, sig_ctx, message)

    def sign1(protected, unprotected, payload, sig, tag=18):
        return cbor({0: 5, 1: Tag(tag, [protected, unprotected, payload, sig])}).hex()

    extra_header = protected_header(quorum_pub)
    extra_header[3] = "application/cbor"
    signature_parse_rejects = [
        {"reason": "attached payload", "signature_record": sign1(protected, {}, message, sig_bytes)},
        {"reason": "non-empty unprotected map", "signature_record": sign1(protected, {4: quorum_kid[2]}, None, sig_bytes)},
        {"reason": "extra protected parameter", "signature_record": sign1(cbor(extra_header), {}, None, sig_bytes)},
        {"reason": "empty protected header", "signature_record": sign1(b"", {}, None, sig_bytes)},
        {"reason": "protected header that is not CBOR", "signature_record": sign1(b"\xff\xff\xff", {}, None, sig_bytes)},
        {"reason": "tag 17 instead of 18", "signature_record": sign1(protected, {}, None, sig_bytes, tag=17)},
        {"reason": "signature of 4626 bytes", "signature_record": sign1(protected, {}, None, sig_bytes[:-1])},
    ]

    def key_record(cose):
        return cbor({0: 1, 1: cose}).hex()

    def with_cose(**changes):
        cose = cose_key(ALG_ML_DSA_87, quorum_pub)
        for label, value in changes.values():
            if value is None:
                del cose[label]
            else:
                cose[label] = value
        return key_record(cose)

    quorum_id_hex = cbor(quorum_kid).hex()
    bad_kem = bytearray(kem_pub)
    bad_kem[0] = 0xFF
    bad_kem[1] |= 0x0F  # first coefficient becomes 4095, which is not below q = 3329
    off_curve = bytearray(kem_pub)
    off_curve[-1] ^= 1
    public_key_parse_rejects = [
        {"reason": "extra COSE_Key label 4 (key_ops)", "record": with_cose(a=(4, [2]))},
        {"reason": "kid (label 2)", "record": with_cose(a=(2, quorum_kid[2]))},
        {"reason": "priv (label -2)", "record": with_cose(a=(-2, derive(seed, labels[0].encode())))},
        {"reason": "kty 2 (EC2)", "record": with_cose(a=(1, 2))},
        {"reason": "unknown alg -49", "record": with_cose(a=(3, -49))},
        {"reason": "alg -65540 (legacy P-256)", "record": with_cose(a=(3, ALG_P256))},
        {"reason": "retired alg -65537 (ML-KEM-1024 HPKE)", "record": with_cose(a=(3, ALG_RETIRED_ML_KEM_1024))},
        {"reason": "pub of 2591 bytes", "record": with_cose(a=(-1, quorum_pub[:-1]))},
    ]
    for r in public_key_parse_rejects:
        r["pinned_key_id"] = quorum_id_hex
    public_key_parse_rejects += [{
        "reason": reason,
        "record": key_record(cose_key(ALG_ML_KEM_1024_P384, bytes(bad))),
        "pinned_key_id": cbor(kem_kid).hex(),
    } for reason, bad in [
        ("ML-KEM-1024 half fails the FIPS 203 encapsulation key check", bad_kem),
        ("P-384 half is not on the curve", off_curve),
    ]]
    public_key_parse_rejects.append({
        "reason": "retired alg -65537 with a 1568-byte ML-KEM-1024 key",
        "record": key_record(cose_key(ALG_RETIRED_ML_KEM_1024, kem_pub[:1568])),
        "pinned_key_id": cbor(kem_kid).hex(),
    })

    binding = sha(b"qos_key_set example manifest")
    share_ctx = "qos/share-post/v1"
    target = cbor({0: 10, 1: context(share_ctx), 2: public_key_record(ALG_ML_KEM_1024_P384, kem_pub), 3: binding})
    _, _, _, target_sig, target_sig_record = cose_sign("ephemeral", ephemeral_pub, "qos/encryption-target/v1", target)
    signed_target = cbor({0: 11, 1: Raw(target), 2: target_sig_record})

    info = cbor({0: 9, 1: ALG_ML_KEM_1024_P384, 2: kem_kid[2], 3: context(share_ctx)})
    aad = binding + cbor(ephemeral_kid)
    ikme = bytes(range(0x80, 0xD0))
    enc, shared_secret = kem_encap("kem", kem_pub, ikme)
    assert len(enc) == 1665
    plaintext = b"qos_key_set test share 001"
    ciphertext = hpke_seal(shared_secret, info, aad, plaintext)
    envelope = cbor({0: 8, 1: ALG_ML_KEM_1024_P384, 2: kem_kid[2], 3: enc, 4: ciphertext})

    ephemeral_key_ids = cbor({0: 15, 1: [p256_kid, ephemeral_kid]})
    assert len(ephemeral_key_ids) == 90

    # Key table: the manifest's quorum key is the legacy P-256 key; the quorum ML-DSA key is
    # used here as an operator key.
    p256_text, quorum_text, ephemeral_text, kem_text = map(text_id, (p256_kid, quorum_kid, ephemeral_kid, kem_kid))
    quorum_record = cbor(public_key_record(ALG_ML_DSA_87, quorum_pub))
    ephemeral_record = cbor(public_key_record(ALG_ML_DSA_87, ephemeral_pub))
    kem_record = cbor(public_key_record(ALG_ML_KEM_1024_P384, kem_pub))
    e_quorum = table_entry("coseKey", "mlDsa87KeyId", quorum_kid, quorum_record)
    e_ephemeral = table_entry("coseKey", "mlDsa87KeyId", ephemeral_kid, ephemeral_record)
    e_p256 = table_entry("p256LegacyKey", "p256KeyId", p256_kid, p256_pub)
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

    b64_padded = base64.urlsafe_b64encode(p256_pub).decode()
    assert b64_padded.endswith("=")
    dup_member = table.replace('"type":"coseKey"}', '"type":"coseKey","type":"coseKey"}', 1)
    assert dup_member != table
    kem_entry = table_entry("coseKey", "mlKem1024P384KeyId", kem_kid, kem_record)
    p256_as_cose = table_entry("coseKey", "p256KeyId", p256_kid, p256_pub)
    key_table_rejects = [
        reject("entry with an unknown member", changed(e_quorum, note="x")),
        reject("entry with an unknown type", changed(e_quorum, type="jwk")),
        reject("entries not sorted by id text", list(reversed(entries))),
        reject("duplicate entry", sorted(entries + [e_quorum], key=lambda e: e["id"]["id"].encode())),
        reject("id node with an extra member", changed(e_quorum, id=dict(e_quorum["id"], x=1))),
        reject("bare string id", changed(e_quorum, id=e_quorum["id"]["id"])),
        reject("key with base64url padding", changed(e_p256, key=b64_padded)),
        reject("key is not a strict key record (trailing byte)", changed(e_quorum, key=b64u(quorum_record + b"\x00"))),
        reject("coseKey entry with a p256KeyId", replaced(e_p256, p256_as_cose)),
        reject("coseKey entry with an mlKem1024P384KeyId", sorted(entries + [kem_entry], key=lambda e: e["id"]["id"].encode()),
               ids + [kem_text]),
        reject("p256LegacyKey entry for an id that is not the quorum key id", entries, quorum=quorum_text),
        reject("p256LegacyKey key not 130 bytes", changed(e_p256, key=b64u(p256_pub[:-1]))),
        reject("id node differs from the id computed from the key",
               [e if e not in (e_quorum, e_ephemeral) else dict(e, key=(e_ephemeral if e is e_quorum else e_quorum)["key"]) for e in entries]),
        reject("entry that no manifest id refers to", entries, [p256_text, quorum_text]),
        reject("manifest id with no entry", [e for e in entries if e is not e_ephemeral]),
        reject("duplicate JSON member name", dup_member),
    ]

    seed_hex = seed.hex()
    q_id = cbor(quorum_kid)
    digest = quorum_kid[2]
    strict = [
        (q_id, True, "the quorum key id"),
        (bytes.fromhex("a30138310002025820") + digest, False, "unsorted map keys"),
        (bytes.fromhex("a300020002025820") + digest, False, "duplicate key"),
        (bytes.fromhex("a3001802013831025820") + digest, False, "integer not in shortest form"),
        (b"\xbf" + q_id[1:] + b"\xff", False, "indefinite-length map"),
        (q_id + b"\x00", False, "trailing byte"),
        (cbor({0: 99, 1: ALG_ML_DSA_87, 2: digest}), False, "unknown type value 99"),
        (cbor({1: ALG_ML_DSA_87, 2: digest}), False, "no type member"),
        (cbor({0: 2, 1: ALG_ML_DSA_87, 2: digest, 3: 0}), False, "unknown label 3"),
        (cbor({0: 2, 1: ALG_ML_DSA_87, 2: digest[:31]}), False, "digest of 31 bytes"),
        (cbor(Tag(24, q_id)), False, "tag 24 around the id"),
        (cbor({0: 3, 1: ALG_ML_DSA_87, 2: digest}), False, "type 3 (P-256 digest) with alg -50"),
        (cbor({0: 2, 1: ALG_RETIRED_ML_KEM_1024, 2: digest}), False, "retired alg -65537"),
    ]

    print(json.dumps({
        "derivation": {"seed": seed_hex, "outputs": derivation},
        "signing_keys": {
            "quorum": key_vector(ALG_ML_DSA_87, quorum_pub),
            "ephemeral": key_vector(ALG_ML_DSA_87, ephemeral_pub),
        },
        "one_time_target_key": target_key,
        "p256_key_id": {"public_key": p256_pub.hex(), "key_id": cbor(p256_kid).hex(), "key_id_text": p256_text},
        "signature": {
            "key": "quorum",
            "context": sig_ctx,
            "message": message.decode(),
            "protected": protected.hex(),
            "external_aad": external_aad.hex(),
            "sig_structure": sig_structure.hex(),
            "signature_bytes": sig_bytes.hex(),
            "signature_record": cbor(sig_record).hex(),
            "rejects": [
                {"context": "qos/key-forward/v1", "message": message.decode(), "key": "quorum"},
                {"context": sig_ctx, "message": "qos_key_set test message 002", "key": "quorum"},
                {"context": sig_ctx, "message": message.decode(), "key": "ephemeral"},
            ],
        },
        "signature_parse_rejects": signature_parse_rejects,
        "signature_wrong_context": {
            "key": "ephemeral",
            "context": sig_ctx,
            "message": target.hex(),
            "signature_record": cbor(target_sig_record).hex(),
        },
        "public_key_parse_rejects": public_key_parse_rejects,
        "signed_target": {
            "context": share_ctx,
            "binding": binding.hex(),
            "target": target.hex(),
            "signature_bytes": target_sig.hex(),
            "signature_record": cbor(target_sig_record).hex(),
            "signed_target": signed_target.hex(),
            "rejected_context": "qos/key-forward/v1",
            "wrong_binding": sha(b"qos_key_set other manifest").hex(),
        },
        "envelope_inputs": {"info": info.hex(), "aad": aad.hex()},
        "envelope": {
            "encapsulation_randomness": ikme.hex(),
            "shared_secret": shared_secret.hex(),
            "context": share_ctx,
            "aad": aad.hex(),
            "plaintext": plaintext.decode(),
            "envelope": envelope.hex(),
        },
        "pcr_commitment": {
            "manifest_hash": binding.hex(),
            "ephemeral_key_ids": ephemeral_key_ids.hex(),
            "setup": pcr_vector("qos-setup-manifest-pcr-commitment-v2", binding, ephemeral_key_ids),
            "live": pcr_vector("qos-live-manifest-pcr-commitment-v2", binding, ephemeral_key_ids),
        },
        "key_table": {"quorum_key_id": p256_text, "ids": ids, "table": table, "rejects": key_table_rejects},
        "seed_files": [
            {"input": "eph-seed-v1:" + seed_hex, "kind": "ephemeral", "accept": True},
            {"input": "eph-seed-v1:" + seed_hex + "\n", "kind": "ephemeral", "accept": True},
            {"input": "op-seed-v1:" + seed_hex, "kind": "ephemeral", "accept": False},
            {"input": seed_hex, "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed_hex.upper(), "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed_hex + "\n\n", "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed_hex[2:], "kind": "ephemeral", "accept": False},
            {"input": seed_hex, "kind": "quorum", "accept": True},
        ],
        "strict_decoding": [{"input": i.hex(), "accept": a, "reason": r} for i, a, r in strict],
        "base64url": [
            {"input": "AAECAw", "bytes": "00010203"},
            {"input": "AAECAw==", "bytes": None},
            {"input": "AAECAx", "bytes": None},
            {"input": "AA+CAw", "bytes": None},
            {"input": "AAEC Aw", "bytes": None},
        ],
    }, indent=1))
