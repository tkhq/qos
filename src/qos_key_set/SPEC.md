# QOS Key Set Specification

QOS separates signing keys from one-time encryption keys. Each operation
binds a domain from section 6. Stop on any failed check.

`CBOR(x)` means deterministic encoding. `strict_decode(T, bytes)` checks
both the encoding and the CDDL schema for `T` (section 7). In pseudocode,
`||` concatenates bytes and `Record(...)` fills the record's fields in label
order, starting at 1. Label 0 always carries the registered type.

## 1. Seeds and Derivation

Store, share or forward only the 32-byte seed. Keep derived private keys in
memory. Derive each signing key with [HKDF-SHA512](https://www.rfc-editor.org/rfc/rfc5869).

| Role | Derivation label | Seed file prefix |
|---|---|---|
| Quorum | `qos_key_set/v1/quorum/ml-dsa-87` | None |
| Ephemeral auth (per boot) | `qos_key_set/v1/ephemeral/ml-dsa-87` | `eph-seed-v1:` |
| Operator auth | `qos_key_set/v1/operator/ml-dsa-87` | `op-seed-v1:` |

```text
SIGNING_KEY(seed, label):
    prk = HKDF-Extract-SHA512(salt=b"qos_key_set/v1", ikm=seed)
    info = b"qos_key_set/v1/info" || u32_be(len(label)) || label
    signing_seed = HKDF-Expand-SHA512(prk, info, length=32)
    return ML-DSA-87.KeyGen_internal(signing_seed)
```

Encode labels as ASCII and their byte lengths as unsigned 32-bit big-endian
integers. Seed files contain the exact prefix, 64 lowercase hex characters
and an optional final line feed (`0x0A`). Quorum readers also accept
mixed-case hex, an optional `0x` prefix and surrounding whitespace.

## 2. Public Keys and Key IDs

| Suite | COSE `alg` | Text name | Public key bytes |
|---|---|---|---|
| ML-DSA-87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) | `-50` | `ml-dsa-87` | 2592 |
| ML-KEM-1024+P-384 HPKE (`QOS-HPKE-MLKEM1024-P384`) | `-65538` | `ml-kem-1024-p384` | 1665 |
| Legacy P-256 (key IDs only) | `-65540` | `p256` | 130 |

QOS uses private-use values for hybrid HPKE and legacy P-256.

```cddl
PublicKey = { 0 => 1, 1 => CoseKey }
CoseKey = { 1 => 7, 3 => -50 / -65538, -1 => bstr }  ; kty (AKP), alg, pub
KeyId = ThumbprintKeyId / P256KeyId
ThumbprintKeyId = { 0 => 2, 1 => -50 / -65538, 2 => Digest }
P256KeyId = { 0 => 3, 1 => -65540, 2 => Digest }
Digest = bstr .size 32
```

A key ID pairs the suite's `alg` with a digest. Its text form is
`text_name || ":" || base64url(digest)`. Encoded ID lengths vary by suite.

- For a `PublicKey`, hash the deterministic CBOR of the inner
  [COSE_Key](https://www.rfc-editor.org/rfc/rfc9052#section-7) at label 1
  with SHA-256 ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)).
- For legacy P-256, hash the raw public key with SHA-256. It consists of two
  uncompressed P-256 points, encryption first and signing second.

Require the exact public key length above. For the hybrid key, validate the
first 1568 bytes as a [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
encapsulation key and the last 97 as an uncompressed P-384 point on the curve.
When loading a pinned key, require its computed ID to equal the full ID
already trusted by the caller.

## 3. ML-DSA-87 Signatures

Use hedged ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
with an empty FIPS context. Send the message separately from the tagged
[COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2).

```cddl
Signature = { 0 => 5, 1 => #6.18([bstr .cbor Header, {}, nil, bstr .size 4627]) }
Header = { 1 => -50, 4 => Digest }  ; alg (ML-DSA-87), kid
```

The verifier supplies the pinned key and expected domain independently.
Strictly decode the signature and its embedded header, including when
nested in a signed target. The message is a byte string of any length.

```text
SIGNATURE_INPUT(key, domain, message):
    protected = CBOR({1: -50, 4: digest_of(key)})
    external_aad = CBOR(Domain(domain))
    input = CBOR(["Signature1", protected, external_aad, message])
    return (protected, input)

SIGN(domain, message, private_key):
    (protected, input) = SIGNATURE_INPUT(public_key_of(private_key), domain, message)
    sig = ML-DSA-87.Sign(private_key, input, ctx="")
    return Signature(tag18([protected, {}, nil, sig]))

VERIFY(domain, message, signature, public_key):
    (expected, input) = SIGNATURE_INPUT(public_key, domain, message)
    (protected, {}, nil, sig) = contents of tag 18 in signature[1]
    require protected == expected
    require ML-DSA-87.Verify(public_key, input, sig, ctx="")
```

## 4. ML-KEM-1024+P-384 HPKE

Use [HPKE](https://www.rfc-editor.org/rfc/rfc9180) base mode, one message
per encapsulation. For key forwarding, sign the encoded envelope with the
quorum key under `qos/key-forward-auth/v1`. Verify that signature against
the pinned quorum key before decrypting.

| Component | HPKE ID | Algorithm |
|---|---|---|
| KEM | `0x0051` | [MLKEM1024-P384](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) with SHA3-256 combiner |
| KDF | `0x0002` | HKDF-SHA384 |
| AEAD | `0x0002` | AES-256-GCM |

The private key is a 32-byte seed. The encapsulation consists of a 1568-byte
ML-KEM-1024 ciphertext followed by a 97-byte uncompressed P-384 point.

```cddl
Envelope = {
  0 => 8, 1 => -65538, 2 => Digest,  ; type, alg, recipient kid
  3 => bstr .size 1665,              ; enc
  4 => bstr                          ; ciphertext including 16-byte tag
}
EnvelopeInfo = { 0 => 9, 1 => -65538, 2 => Digest, 3 => Domain }
```

Both sides compute `info` locally using the recipient key's digest and the
expected encryption domain. Support `info` lengths through 115 bytes.
Section 5 defines `aad` for one-time targets.

```text
kid = recipient_key_digest
info = CBOR(EnvelopeInfo(-65538, kid, Domain(encryption_domain)))

ENCRYPT(public_key, aad, plaintext):
    (enc, ciphertext) = HPKE.SealBase(public_key, info, aad, plaintext)
    return CBOR(Envelope(-65538, kid, enc, ciphertext))

DECRYPT(private_key, aad, bytes):
    e = strict_decode(Envelope, bytes)
    require e[2] == kid and len(e[4]) >= 16
    return HPKE.OpenBase(e[3], private_key, info, aad, e[4])
```

Return one opaque error for all decryption failures.

## 5. One-Time Encryption Targets

The receiver signs a fresh encryption key for each message. The sender
independently establishes the expected 32-byte binding and encryption
domain (share posting or key forwarding).

```cddl
Target = { 0 => 10, 1 => Domain, 2 => PublicKey, 3 => bstr .size 32 }
SignedTarget = { 0 => 11, 1 => Target, 2 => Signature }
EphemeralKeyIds = { 0 => 15, 1 => [P256KeyId, ThumbprintKeyId] }
```

`EphemeralKeyIds` lists the legacy ephemeral ID first and the ephemeral
auth signing ID second. The latter must identify an ML-DSA-87 key.

```text
target_domain = "qos/encryption-target/v1"

NEW_TARGET(domain, binding, auth_private):
    (private, public) = ML-KEM-1024+P-384.KeyGen(32 fresh bytes from the OS)
    key = PublicKey({1: 7, 3: -65538, -1: public})
    target = Target(Domain(domain), key, binding)
    signature = SIGN(target_domain, CBOR(target), auth_private)
    auth_key_id = key_id_of(public_key_of(auth_private))
    retain (private, domain, binding, auth_key_id) in memory only
    return CBOR(SignedTarget(target, signature))

VERIFY_TARGET(bytes, domain, binding, pinned_auth_public):
    signed = strict_decode(SignedTarget, bytes)
    target = signed[1]
    VERIFY(target_domain, CBOR(target), signed[2], pinned_auth_public)
    require target[1] == Domain(domain) and target[3] == binding
    require target[2] is a valid hybrid public key record (section 2)
    return target[2][1][-1]  ; raw recipient public key
```

Encrypt only to a verified target. Both sides use the verified domain for
`info` and the full ID of the ephemeral signing key for the additional
authenticated data.

```text
aad = binding || CBOR(auth_key_id)
```

The receiver uses the retained values for decryption. Delete the one-time
private key after the first attempt, including on failure.

## 6. Domains

```cddl
Domain = { 0 => 6, 1 => tstr }
```

| Label | Operation |
|---|---|
| `qos/manifest-approval/v1` | Operator signs a manifest-set approval |
| `qos/share-approval/v1` | Operator signs a share-set approval at provisioning |
| `qos/key-forward-auth/v1` | Quorum signs a key-forward envelope |
| `qos/encryption-target/v1` | Ephemeral auth key signs a target |
| `qos/key-forward/v1` | Encrypt a forwarded quorum seed |
| `qos/share-post/v1` | Encrypt a posted share |

Accept only registered labels for the intended operation. Labels start
with `qos/`, contain at most 64 characters and use only `a-z`, `0-9`, `.`,
`/`, `-` and `_`.

## 7. Encoding

Accept exactly one [deterministic CBOR](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)
item matching the requested schema. Reject noncanonical input before
re-encoding it.

- Require definite lengths and shortest encodings of integers, lengths and tags.
- Require unique map keys sorted bytewise by their encodings. Reject extra or missing fields.
- Reject floats, integers below `-2^63`, invalid UTF-8, nesting deeper than 16
  and simple values other than `false`, `true` and `null`.
- Allow tag 18 only around the `COSE_Sign1` inside a `Signature`.

Encode binary values as CBOR byte strings. For binary values in text, use
[unpadded base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5).
Reject padding, whitespace, characters outside the alphabet and nonzero
trailing bits. Seed files use hex (section 1).

### Object registry

These IDs apply only to label 0 of QOS key-set records. Nested COSE
structures retain their own labels.

| ID | Record |
|---|---|
| 1 | `PublicKey` |
| 2 | `ThumbprintKeyId` |
| 3 | `P256KeyId` |
| 5 | `Signature` |
| 6 | `Domain` |
| 8 | `Envelope` |
| 9 | `EnvelopeInfo` (local only) |
| 10 | `Target` |
| 11 | `SignedTarget` |
| 15 | `EphemeralKeyIds` |

### Registry rules

- Never reuse published values or change their meaning. New assignments
  may be added without changing the format version.
- Reject unknown values and values assigned to a different object.
- Removing a published value requires a new version of the enclosing format.
- All current labels are required. Future optional labels must define
  what their absence means.

## 8. Test Vectors

[Shared vectors](vectors.json) cover keys, signatures, targets, envelopes,
PCR commitments and rejection cases. The [generator](tests/vectors/generate.py)
uses deterministic FIPS 204 signatures and fixed randomness for the one-time
key and encapsulation. Production implementations must use hedged signatures
and fresh randomness.
