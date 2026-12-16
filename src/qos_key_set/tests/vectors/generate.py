"""Regenerate vectors.json with OpenSSL 4.1.0 or later, cbor2 and cryptography.

From this directory, run
    python3 -I generate.py /path/to/openssl > ../../vectors.json
"""

import argparse, base64, hashlib, hmac, json, subprocess, tempfile  # isort: skip
from dataclasses import dataclass
from pathlib import Path

from cbor2 import CBORTag, dumps
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ALG_ML_DSA_87 = -50
ALG_ML_KEM_1024_P384 = -65538
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
ALG_P256 = -65540


def cbor(value) -> bytes:
    # All map labels here encode to one byte, so canonical and bytewise ordering agree.
    return dumps(value, canonical=True)


def base64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def canonical_json(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def derive(seed: bytes, label: bytes) -> bytes:
    info = b"qos_key_set/v1/info" + len(label).to_bytes(4, "big") + label
    return HKDF(hashes.SHA512(), length=32, salt=b"qos_key_set/v1", info=info).derive(seed)


@dataclass(frozen=True)
class OpenSSL:
    binary: str
    directory: Path

    def run(self, *args: str | Path) -> bytes:
        return subprocess.run([self.binary, *args], check=True, stdout=subprocess.PIPE).stdout

    def keygen(self, alg: str, seed: bytes, name: str, public_len: int) -> bytes:
        key = self.directory / name
        self.run("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed.hex(), "-out", key)
        return self.run("pkey", "-in", key, "-pubout", "-outform", "DER")[-public_len:]

    def sign(self, name: str, data: bytes) -> bytes:
        message = self.directory / "message"
        message.write_bytes(data)
        key = self.directory / name
        return self.run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message, "-pkeyopt", "deterministic:1")

    def ml_kem_encap(self, randomness: bytes) -> tuple[bytes, bytes]:
        public = self.directory / "kem.pub"
        secret = self.directory / "secret"
        self.run("pkey", "-in", self.directory / "kem", "-pubout", "-out", public)
        options = "hexikme:" + randomness.hex()
        ciphertext = self.run("pkeyutl", "-encap", "-pubin", "-inkey", public, "-pkeyopt", options, "-secret", secret)
        return ciphertext, secret.read_bytes()


def cose_key(alg, pub):
    return {1: 7, 3: alg, -1: pub}


def public_key_record(alg, pub):
    return {0: 1, 1: cose_key(alg, pub)}


def key_id(alg, pub):
    return {0: 2, 1: alg, 2: sha256(cbor(cose_key(alg, pub)))}


TEXT_NAME = {ALG_ML_DSA_87: "ml-dsa-87", ALG_ML_KEM_1024_P384: "ml-kem-1024-p384", ALG_P256: "p256"}


def text_id(kid):
    return TEXT_NAME[kid[1]] + ":" + base64url(kid[2])


def key_vector(alg, pub):
    kid = key_id(alg, pub)
    return {
        "public_key": pub.hex(),
        "public_key_record": cbor(public_key_record(alg, pub)).hex(),
        "key_id": cbor(kid).hex(),
        "key_id_text": text_id(kid),
    }


def context(label):
    return {0: 5, 1: label}


def protected_header(pub):
    return {1: ALG_ML_DSA_87, 4: key_id(ALG_ML_DSA_87, pub)[2]}


def cose_sign(openssl: OpenSSL, key: str, pub: bytes, ctx: str, msg: bytes):
    protected = cbor(protected_header(pub))
    aad = cbor(context(ctx))
    to_sign = cbor(["Signature1", protected, aad, msg])
    sig = openssl.sign(key, to_sign)
    assert len(sig) == 4627
    MLDSA87PublicKey.from_public_bytes(pub).verify(sig, to_sign)
    record = {0: 4, 1: CBORTag(18, [protected, {}, None, sig])}
    return protected, sig, record


def p384_scalar(seed: bytes) -> ec.EllipticCurvePrivateKey:
    """RandomScalar of draft-irtf-cfrg-concrete-hybrid-kems for one 48-byte draw."""
    scalar = int.from_bytes(seed, "big")
    assert 0 < scalar < P384_ORDER
    return ec.derive_private_key(scalar, ec.SECP384R1())


def uncompressed_point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def kem_keygen(openssl: OpenSSL, seed: bytes) -> bytes:
    """Derive the hybrid public key from a 32-byte seed."""
    expanded = hashlib.shake_256(seed).digest(64 + 48)
    pq_public = openssl.keygen("ML-KEM-1024", expanded[:64], "kem", 1568)
    return pq_public + uncompressed_point(p384_scalar(expanded[64:]))


def kem_encap(openssl: OpenSSL, public_key: bytes, randomness: bytes) -> tuple[bytes, bytes]:
    """Use 32 bytes of ML-KEM randomness followed by a 48-byte P-384 scalar."""
    pq_ciphertext, pq_secret = openssl.ml_kem_encap(randomness[:32])
    recipient = public_key[1568:]
    ephemeral = p384_scalar(randomness[32:])
    point = uncompressed_point(ephemeral)
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), recipient)
    ecdh_secret = ephemeral.exchange(ec.ECDH(), peer)
    combined = pq_secret + ecdh_secret + point + recipient + b"MLKEM1024-P384"
    return pq_ciphertext + point, hashlib.sha3_256(combined).digest()


def labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, b"HPKE-v1" + suite + label + ikm, hashlib.sha384).digest()


def labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    return HKDFExpand(hashes.SHA384(), length=length, info=info).derive(prk)


def hpke_seal(shared_secret: bytes, info: bytes, aad: bytes, plaintext: bytes) -> bytes:
    suite = b"HPKE" + (0x0051).to_bytes(2, "big") + (2).to_bytes(2, "big") + (2).to_bytes(2, "big")
    psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite, b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(suite, shared_secret, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", ctx, 32)
    nonce = labeled_expand(suite, secret, b"base_nonce", ctx, 12)
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def p256_point(label: bytes) -> bytes:
    return uncompressed_point(ec.derive_private_key(int.from_bytes(sha256(label), "big"), ec.SECP256R1()))


def pcr_vector(domain, binding, ephemeral_key_id):
    data = canonical_json(
        {"domain": domain, "ephemeralPublicKey": ephemeral_key_id.hex(), "manifestHash": binding.hex()}
    )
    commitment = hashlib.sha384(data.encode()).digest()
    return {
        "domain": domain,
        "input": data,
        "commitment": commitment.hex(),
        "pcr": hashlib.sha384(bytes(48) + commitment).hexdigest(),
    }


def signature_rejects(operator_pub: bytes, protected: bytes, message: bytes, sig_bytes: bytes):
    operator_kid = key_id(ALG_ML_DSA_87, operator_pub)

    def sign1(protected, unprotected, payload, sig, tag=18):
        return cbor({0: 4, 1: CBORTag(tag, [protected, unprotected, payload, sig])}).hex()

    extra_header = protected_header(operator_pub)
    extra_header[3] = "application/cbor"
    cases = [
        ("attached payload", sign1(protected, {}, message, sig_bytes)),
        ("non-empty unprotected map", sign1(protected, {4: operator_kid[2]}, None, sig_bytes)),
        ("extra protected parameter", sign1(cbor(extra_header), {}, None, sig_bytes)),
        ("empty protected header", sign1(b"", {}, None, sig_bytes)),
        ("protected header that is not CBOR", sign1(b"\xff\xff\xff", {}, None, sig_bytes)),
        ("tag 17 instead of 18", sign1(protected, {}, None, sig_bytes, tag=17)),
        ("signature of 4626 bytes", sign1(protected, {}, None, sig_bytes[:-1])),
    ]

    return [{"reason": reason, "signature_record": record} for reason, record in cases]


def public_key_rejects(quorum_pub: bytes, quorum_seed: bytes, kem_pub: bytes):
    quorum_kid = key_id(ALG_ML_DSA_87, quorum_pub)
    kem_kid = key_id(ALG_ML_KEM_1024_P384, kem_pub)

    def with_cose(label, value):
        key = cose_key(ALG_ML_DSA_87, quorum_pub)
        key[label] = value
        return key

    bad_kem = bytearray(kem_pub)
    bad_kem[0] = 0xFF
    bad_kem[1] |= 0x0F  # first coefficient becomes 4095, which is not below q = 3329
    off_curve = bytearray(kem_pub)
    off_curve[-1] ^= 1
    cases = [
        ("extra COSE_Key label 4 (key_ops)", with_cose(4, [2])),
        ("kid (label 2)", with_cose(2, quorum_kid[2])),
        ("priv (label -2)", with_cose(-2, quorum_seed)),
        ("kty 2 (EC2)", with_cose(1, 2)),
        ("unknown alg -49", with_cose(3, -49)),
        ("alg -65540 (legacy P-256)", with_cose(3, ALG_P256)),
        ("pub of 2591 bytes", with_cose(-1, quorum_pub[:-1])),
    ]

    kem_cases = [
        ("truncated hybrid public key", cose_key(ALG_ML_KEM_1024_P384, kem_pub[:-1])),
        ("ML-KEM-1024 half fails the FIPS 203 encapsulation key check", cose_key(ALG_ML_KEM_1024_P384, bytes(bad_kem))),
        ("P-384 half is not on the curve", cose_key(ALG_ML_KEM_1024_P384, bytes(off_curve))),
    ]
    return [
        {"reason": reason, "record": cbor({0: 1, 1: key}).hex(), "pinned_key_id": cbor(kid).hex()}
        for kid, group in [(quorum_kid, cases), (kem_kid, kem_cases)]
        for reason, key in group
    ]


def strict_decoding_cases(quorum_kid):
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
        (cbor(CBORTag(24, q_id)), False, "tag 24 around the id"),
        (cbor({0: 3, 1: ALG_ML_DSA_87, 2: digest}), False, "type 3 (P-256 digest) with alg -50"),
        (cbor({0: 2, 1: -49, 2: digest}), False, "unknown alg -49"),
    ]

    return [{"input": data.hex(), "accept": accept, "reason": reason} for data, accept, reason in strict]


def seed_file_cases(seed_hex: str):
    return [
        {"input": "eph-seed-v1:" + seed_hex, "kind": "ephemeral", "accept": True},
        {"input": "eph-seed-v1:" + seed_hex + "\n", "kind": "ephemeral", "accept": True},
        {"input": "op-seed-v1:" + seed_hex, "kind": "ephemeral", "accept": False},
        {"input": seed_hex, "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v1:" + seed_hex.upper(), "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v1:" + seed_hex + "\n\n", "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v1:" + seed_hex[2:], "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v2:" + seed_hex, "kind": "ephemeral", "accept": False},
        {"input": "EPH-SEED-V1:" + seed_hex, "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v1:" + seed_hex + " ", "kind": "ephemeral", "accept": False},
        {"input": "eph-seed-v1:" + seed_hex + "00", "kind": "ephemeral", "accept": False},
        {"input": " eph-seed-v1:" + seed_hex, "kind": "ephemeral", "accept": False},
        {"input": seed_hex, "kind": "quorum", "accept": True},
    ]


def envelope_vector(openssl: OpenSSL, kem_pub: bytes, ephemeral_kid, binding: bytes, share_ctx: str):
    kem_kid = key_id(ALG_ML_KEM_1024_P384, kem_pub)
    info = cbor({0: 7, 1: ALG_ML_KEM_1024_P384, 2: kem_kid[2], 3: context(share_ctx)})
    aad = binding + cbor(ephemeral_kid)
    encapsulation_randomness = bytes(range(0x80, 0xD0))
    enc, shared_secret = kem_encap(openssl, kem_pub, encapsulation_randomness)
    assert len(enc) == 1665
    plaintext = b"qos_key_set test share 001"
    ciphertext = hpke_seal(shared_secret, info, aad, plaintext)
    envelope = cbor({0: 6, 1: ALG_ML_KEM_1024_P384, 2: kem_kid[2], 3: enc, 4: ciphertext})

    return {"context": share_ctx, "plaintext": plaintext.decode(), "envelope": envelope.hex()}


def signing_key(openssl: OpenSSL, seed: bytes, role: str) -> tuple[bytes, bytes]:
    signing_seed = derive(seed, f"qos_key_set/v1/{role}/ml-dsa-87".encode())
    public = openssl.keygen("ML-DSA-87", signing_seed, role, 2592)
    return signing_seed, public


def pcr_commitment(binding: bytes, ephemeral_kid):
    key_id = cbor(ephemeral_kid)
    return {
        "manifest_hash": binding.hex(),
        "ephemeral_key_id": key_id.hex(),
        "setup": pcr_vector("qos-setup-auth-key-pcr-commitment-v1", binding, key_id),
        "live": pcr_vector("qos-live-auth-key-pcr-commitment-v1", binding, key_id),
    }


def generate(openssl: OpenSSL) -> dict:
    seed = bytes(range(32))
    quorum_seed, quorum_pub = signing_key(openssl, seed, "quorum")
    _, ephemeral_pub = signing_key(openssl, seed, "ephemeral")
    ephemeral_kid = key_id(ALG_ML_DSA_87, ephemeral_pub)

    kem_seed = bytes(range(0x40, 0x60))
    kem_pub = kem_keygen(openssl, kem_seed)
    assert len(kem_pub) == 1665
    target_key = key_vector(ALG_ML_KEM_1024_P384, kem_pub)
    target_key["seed"] = kem_seed.hex()

    # Legacy P-256 key: encryption point, then signing point (qos_p256 encoding).
    p256_pub = p256_point(b"qos_key_set test p256 encryption key") + p256_point(b"qos_key_set test p256 signing key")
    assert len(p256_pub) == 130
    p256_kid = {0: 3, 1: ALG_P256, 2: sha256(p256_pub)}

    message = b"qos_key_set test message 001"
    _, operator_pub = signing_key(openssl, seed, "operator")
    sig_ctx = "qos/manifest-approval/v1"
    protected, sig_bytes, sig_record = cose_sign(openssl, "operator", operator_pub, sig_ctx, message)

    binding = sha256(b"qos_key_set example manifest")
    share_ctx = "qos/share-post/v1"
    target = {0: 8, 1: context(share_ctx), 2: public_key_record(ALG_ML_KEM_1024_P384, kem_pub), 3: binding}
    target_bytes = cbor(target)
    _, _, target_sig_record = cose_sign(openssl, "ephemeral", ephemeral_pub, "qos/encryption-target/v1", target_bytes)
    signed_target = cbor({0: 9, 1: target, 2: target_sig_record})

    seed_hex = seed.hex()

    return {
        "derivation": {"seed": seed_hex},
        "signing_keys": {
            "operator": key_vector(ALG_ML_DSA_87, operator_pub),
            "quorum": key_vector(ALG_ML_DSA_87, quorum_pub),
            "ephemeral": key_vector(ALG_ML_DSA_87, ephemeral_pub),
        },
        "one_time_target_key": target_key,
        "p256_key_id": {"public_key": p256_pub.hex(), "key_id": cbor(p256_kid).hex(), "key_id_text": text_id(p256_kid)},
        "signature": {
            "context": sig_ctx,
            "message": message.decode(),
            "signature_record": cbor(sig_record).hex(),
        },
        "signature_parse_rejects": signature_rejects(operator_pub, protected, message, sig_bytes),
        "signature_wrong_context": {
            "context": sig_ctx,
            "message": target_bytes.hex(),
            "signature_record": cbor(target_sig_record).hex(),
        },
        "public_key_parse_rejects": public_key_rejects(quorum_pub, quorum_seed, kem_pub),
        "signed_target": {
            "binding": binding.hex(),
            "signed_target": signed_target.hex(),
            "rejected_context": "qos/key-forward/v1",
            "wrong_binding": sha256(b"qos_key_set other manifest").hex(),
        },
        "envelope": envelope_vector(openssl, kem_pub, ephemeral_kid, binding, share_ctx),
        "pcr_commitment": pcr_commitment(binding, ephemeral_kid),
        "seed_files": seed_file_cases(seed_hex),
        "strict_decoding": strict_decoding_cases(key_id(ALG_ML_DSA_87, quorum_pub)),
        "base64url": [
            {"input": "AAECAw", "bytes": "00010203"},
            {"input": "AAECAw==", "bytes": None},
            {"input": "AAECAx", "bytes": None},
            {"input": "AA+CAw", "bytes": None},
            {"input": "AAEC Aw", "bytes": None},
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate QOS key test vectors as JSON.")
    parser.add_argument("openssl", help="OpenSSL 4.1.0 or later")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        vectors = generate(OpenSSL(args.openssl, Path(directory)))
    print(json.dumps(vectors, indent=1))


if __name__ == "__main__":
    main()
