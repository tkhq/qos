#!/usr/bin/env python3
"""Regenerates vectors.json with OpenSSL (4.1.0 or later), Python's standard library and
the cryptography package.

Run: python3 -I generate.py <openssl binary> > vectors.json
"""
import base64, hashlib, hmac, json, subprocess, sys, tempfile, os

OPENSSL = sys.argv[1]

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def cj(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))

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
    pub = run("pkey", "-in", path(name), "-pubout", "-outform", "DER")[-pub_len:]
    return pub

def sign(key, data):
    with open(path("in"), "wb") as f:
        f.write(data)
    return run("pkeyutl", "-sign", "-rawin", "-inkey", path(key), "-in", path("in"), "-pkeyopt", "deterministic:1")

def jwk(alg, pub):
    return {"alg": alg, "kty": "AKP", "pub": b64u(pub)}

def kid(key):
    return b64u(hashlib.sha256(cj(key).encode()).digest())

def jws(key, signer_jwk, ctx, msg):
    header = cj({"alg": "ML-DSA-87", "crit": ["ctx"], "ctx": ctx, "kid": kid(signer_jwk), "typ": "qos-sig"})
    signing_input = b64u(header.encode()) + "." + b64u(msg)
    sig = sign(key, signing_input.encode())
    return header, signing_input, sig, b64u(header.encode()) + ".." + b64u(sig)

def labeled_extract(suite, salt, label, ikm):
    return hmac.new(salt, b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()

def labeled_expand(suite, prk, label, info, length):
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:length]

def hpke_seal(shared_secret, info, aad, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    suite = b"HPKE" + (0x0042).to_bytes(2, "big") + (1).to_bytes(2, "big") + (2).to_bytes(2, "big")
    psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(suite, shared_secret, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", context, 32)
    nonce = labeled_expand(suite, secret, b"base_nonce", context, 12)
    return AESGCM(key).encrypt(nonce, plaintext, aad)

with tempfile.TemporaryDirectory() as TMP:
    seed = bytes(range(32))
    labels = ["qos_key_set/v1/quorum/ml-dsa-87", "qos_key_set/v1/ephemeral/ml-dsa-87", "qos_key_set/v1/operator/ml-dsa-87"]
    derivation = [{"label": l, "output": derive(seed, l.encode()).hex()} for l in labels]

    quorum_pub = keygen("ML-DSA-87", derive(seed, labels[0].encode()), "quorum", 2592)
    ephemeral_pub = keygen("ML-DSA-87", derive(seed, labels[1].encode()), "ephemeral", 2592)
    quorum_jwk = jwk("ML-DSA-87", quorum_pub)
    ephemeral_jwk = jwk("ML-DSA-87", ephemeral_pub)

    kem_seed = bytes(range(0x40, 0x80))
    kem_pub = keygen("ML-KEM-1024", kem_seed, "kem", 1568)
    kem_dk = run("pkey", "-in", path("kem"), "-outform", "DER")[-3168:]
    kem_jwk = jwk("QOS-HPKE-ML-KEM-1024", kem_pub)

    message = b"qos_key_set test message 001"
    header, signing_input, sig, sig_jws = jws("quorum", quorum_jwk, "qos/key-forward-auth/v1", message)

    binding = hashlib.sha256(b"qos_key_set example manifest").digest()
    target = cj({"context": "qos/share-post/v1", "key": kem_jwk, "manifest_hash": b64u(binding)})
    _, _, _, target_jws = jws("ephemeral", ephemeral_jwk, "qos/encryption-target/v1", target.encode())

    info = cj(["qos_key_set/v1/envelope", "QOS-HPKE-ML-KEM-1024", kid(kem_jwk), "qos/share-post/v1"])
    ephemeral_id = "ml-dsa-87:" + kid(ephemeral_jwk)
    aad = binding + ephemeral_id.encode()

    ikme = bytes(range(0x80, 0xA0))
    run("pkey", "-in", path("kem"), "-pubout", "-out", path("kem.pub"))
    run("pkeyutl", "-encap", "-pubin", "-inkey", path("kem.pub"), "-pkeyopt", "hexikme:" + ikme.hex(),
        "-out", path("enc"), "-secret", path("ss"))
    enc = open(path("enc"), "rb").read()
    shared_secret = open(path("ss"), "rb").read()
    plaintext = b"qos_key_set test share 001"
    ciphertext = hpke_seal(shared_secret, info.encode(), aad, plaintext)

    print(json.dumps({
        "derivation": {"seed": seed.hex(), "outputs": derivation},
        "signing_keys": {
            "quorum": {"jwk": cj(quorum_jwk), "key_id": "ml-dsa-87:" + kid(quorum_jwk)},
            "ephemeral": {"jwk": cj(ephemeral_jwk), "key_id": ephemeral_id},
        },
        "one_time_target_key": {
            "fips203_seed": kem_seed.hex(),
            "decapsulation_key": kem_dk.hex(),
            "jwk": cj(kem_jwk),
            "key_id": "ml-kem-1024:" + kid(kem_jwk),
        },
        "signature": {
            "context": "qos/key-forward-auth/v1",
            "message": message.decode(),
            "header": header,
            "signing_input": signing_input,
            "jws": sig_jws,
            "rejects": [
                {"context": "qos/key-forward/v1", "message": message.decode(), "key": "quorum"},
                {"context": "qos/key-forward-auth/v1", "message": "qos_key_set test message 002", "key": "quorum"},
                {"context": "qos/key-forward-auth/v1", "message": message.decode(), "key": "ephemeral"},
            ],
        },
        "signed_target": {
            "context": "qos/share-post/v1",
            "binding": binding.hex(),
            "target": target,
            "jws": target_jws,
            "rejected_context": "qos/key-forward/v1",
        },
        "envelope_inputs": {"info": info, "aad": aad.hex()},
        "envelope": {
            "encapsulation_randomness": ikme.hex(),
            "shared_secret": shared_secret.hex(),
            "context": "qos/share-post/v1",
            "aad": aad.hex(),
            "plaintext": plaintext.decode(),
            "envelope": cj({"alg": "QOS-HPKE-ML-KEM-1024", "ciphertext": b64u(ciphertext), "enc": b64u(enc), "kid": kid(kem_jwk)}),
        },
        "seed_files": [
            {"input": "eph-seed-v1:" + seed.hex(), "kind": "ephemeral", "accept": True},
            {"input": "eph-seed-v1:" + seed.hex() + "\n", "kind": "ephemeral", "accept": True},
            {"input": "op-seed-v1:" + seed.hex(), "kind": "ephemeral", "accept": False},
            {"input": seed.hex(), "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed.hex().upper().replace("EPH", "eph"), "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed.hex() + "\n\n", "kind": "ephemeral", "accept": False},
            {"input": "eph-seed-v1:" + seed.hex()[2:], "kind": "ephemeral", "accept": False},
            {"input": seed.hex(), "kind": "quorum", "accept": True},
        ],
        "base64url": [
            {"input": "AAECAw", "bytes": "00010203"},
            {"input": "AAECAw==", "bytes": None},
            {"input": "AAECAx", "bytes": None},
            {"input": "AA+CAw", "bytes": None},
            {"input": "AAEC Aw", "bytes": None},
        ],
    }, indent=1))
