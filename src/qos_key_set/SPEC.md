# QOS Key Set Specification

`qos_key_set` is the canonical implementation of the post-quantum successor to `qos_p256`.

## Overview

| Key | Purpose | Source |
|---|---|---|
| Quorum | Sign key-forward envelopes and application messages | Quorum seed |
| Operator auth | Sign manifest and share approvals | Operator seed |
| Ephemeral auth | Sign one-time targets for one boot | Ephemeral seed |
| One-time target | Receive one encrypted message | Fresh randomness |

Signing and encryption use separate keys. Senders encrypt only to verified one-time targets (section 5).
Every signature and ciphertext binds a context label (section 6).

`CBOR` means deterministic encoding. `strict_decode` checks the encoding and the exact schema (section 7).
A failed check stops the operation.

## 1. Seeds and Derivation

Store, share or forward only the 32-byte seed. Keep derived private keys in memory.
Each signing role uses its own [HKDF-SHA512](https://www.rfc-editor.org/rfc/rfc5869) label.

| Seed | Label | File prefix |
|---|---|---|
| Quorum | `qos_key_set/v1/quorum/ml-dsa-87` | None |
| Ephemeral | `qos_key_set/v1/ephemeral/ml-dsa-87` | `eph-seed-v1:` |
| Operator | `qos_key_set/v1/operator/ml-dsa-87` | `op-seed-v1:` |

```text
DERIVE(seed, label):
    prk = HKDF-Extract-SHA512(salt=b"qos_key_set/v1", ikm=seed)
    info = b"qos_key_set/v1/info" || u32_be(len(label)) || label
    return HKDF-Expand-SHA512(prk, info, length=32)

SIGNING_KEY(seed, label):
    (public, private) = ML-DSA-87.KeyGen_internal(DERIVE(seed, label))
    return (private, public)
```

### Seed Files

Write the role's prefix followed by 64 lowercase hex characters and at most one trailing newline.
Reject a mismatched prefix. For legacy `qos_p256` compatibility, the quorum loader also accepts
mixed-case hex, an optional `0x` prefix and surrounding whitespace.

## 2. Public Keys and Key IDs

A key id pairs a suite with a 32-byte digest. Manifests and attestations pin these ids.
The digest for an AKP key ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) is the
[SHA-256 thumbprint](https://www.rfc-editor.org/rfc/rfc9679) of the inner
[COSE_Key](https://www.rfc-editor.org/rfc/rfc9052#section-7). Legacy P-256 uses the raw public key.

| Algorithm | `alg` | Text name | Public key size |
|---|---|---|---|
| ML-DSA-87 | `-50` | `ml-dsa-87` | 2592 bytes |
| ML-KEM-1024+P-384 HPKE | `-65538` (private use) | `ml-kem-1024-p384` | 1665 bytes |
| Legacy P-256 (key ids only) | `-65540` (private use) | `p256` | 130 bytes (`qos_p256` encoding, no `COSE_Key`) |

### Public Key Format

```cddl
PublicKey = {
  0 => 1,                   ; type: TYPE_PUBLIC_KEY
  1 => {
    1 => 7,                 ; kty: AKP
    3 => -50 / -65538,      ; alg, from the suite table
    -1 => bstr,             ; pub: the public key bytes
  },
}
```

### Key ID Format

```cddl
KeyId = ThumbprintKeyId / P256KeyId
ThumbprintKeyId = {
  0 => 2,                   ; type: TYPE_KEY_ID
  1 => -50 / -65538,        ; alg
  2 => bstr .size 32,       ; digest: COSE key thumbprint
}
P256KeyId = {
  0 => 3,                   ; type: TYPE_P256_KEY_ID
  1 => -65540,              ; alg: legacy P-256
  2 => bstr .size 32,       ; digest: SHA-256 of the 130-byte public key
}
```

The encoded key id length depends on the CBOR encoding of `alg`. It is 41 bytes for ML-DSA-87 and 44 bytes for ML-KEM-1024+P-384 and legacy P-256.

The text form, for logs and the CLI, is `text_name(alg) || ":" || base64url(digest)`. A parser rejects a type and alg pair that is not in this CDDL.

### Key IDs and validation

```text
KEY_ID(public_key):
    digest = SHA-256(CBOR(public_key[1]))
    return {0: 2, 1: public_key[1][3], 2: digest}

P256_KEY_ID(p256_public):
    require len(p256_public) == 130
    return {0: 3, 1: -65540, 2: SHA-256(p256_public)}

PARSE_PUBLIC_KEY(bytes, pinned_id):
    key = strict_decode(PublicKey, bytes)
    VALIDATE_PUBLIC_KEY(key)
    require KEY_ID(key) == pinned_id
    return key
```

`VALIDATE_PUBLIC_KEY` requires the exact public key length for the suite.
For ML-KEM-1024+P-384, check the first 1568 bytes as a FIPS 203 encapsulation key
and require the last 97 bytes to encode an uncompressed P-384 point on the curve.
The caller must already trust `pinned_id`.

## 3. ML-DSA-87 Signatures

All three signing roles use hedged ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), category 5)
with an empty FIPS context. The message travels separately from the tagged
[COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2) signature.

### Signature Format

```cddl
Signature = {
  0 => 5,                   ; type: TYPE_SIGNATURE
  1 => #6.18([
    bstr .cbor Header,      ; protected
    {},                     ; unprotected: empty
    nil,                    ; payload: detached
    bstr .size 4627,        ; signature
  ]),
}
Header = {
  1 => -50,                 ; alg
  4 => bstr .size 32,       ; kid: digest of the signing key (section 2)
  16 => "application/qos-sig",   ; typ
}
```

### Signing and verification

Both sides construct the protected header from the signing key's digest and use the
role's expected context. The verifier uses a pinned key and never selects the key,
algorithm or context from the signature.

```text
SIGNATURE_INPUT(key, context, message):
    protected = CBOR({1: -50, 4: KEY_ID(key)[2], 16: "application/qos-sig"})
    aad = CBOR({0: 6, 1: context})
    input = CBOR(["Signature1", protected, aad, message])
    return (protected, input)

SIGN(context, message, private_key):
    (protected, input) = SIGNATURE_INPUT(public_key_of(private_key), context, message)
    sig = ML-DSA-87.Sign(private_key, input, ctx="")
    return {0: 5, 1: 18([protected, {}, nil, sig])}

VERIFY(context, message, signature, public_key):
    record = strict_decode(Signature, signature)
    (expected, input) = SIGNATURE_INPUT(public_key, context, message)
    (protected, {}, nil, sig) = contents of tag 18 in record[1]
    require protected == expected
    require ML-DSA-87.Verify(public_key, input, sig, ctx="")
```

`protected`, `aad` and `message` are byte strings. Messages may have any length. Decode the protected header strictly as `Header`.

## 4. ML-KEM-1024+P-384 HPKE

[HPKE](https://www.rfc-editor.org/rfc/rfc9180) in base mode only:

- **KEM**: MLKEM1024-P384 ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)), HPKE KEM id `0x0051`: ML-KEM-1024 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) and P-384 ECDH, combined with SHA3-256
- **KDF**: HKDF-SHA384, HPKE KDF id `0x0002`
- **AEAD**: AES-GCM-256, HPKE AEAD id `0x0002`
- **Private Key**: 32-byte seed
- **Public Key and Encapsulation Size**: 1665 bytes (1568 bytes of ML-KEM-1024, then a 97-byte uncompressed P-384 point)
- **Tag Size**: 16 bytes

### Envelope Format

```cddl
Envelope = {
  0 => 8,                   ; type: TYPE_ENVELOPE
  1 => -65538,              ; alg
  2 => bstr .size 32,       ; kid: digest of the receiver key (section 2)
  3 => bstr .size 1665,     ; enc: the encapsulated key
  4 => bstr,                ; ciphertext with 16-byte auth tag
}
EnvelopeInfo = {
  0 => 9,                   ; type: TYPE_ENVELOPE_INFO
  1 => -65538,              ; alg
  2 => bstr .size 32,       ; kid
  3 => Context,             ; section 6
}
```

### Encryption and decryption

Both sides derive `info` locally from the recipient's key id and expected encryption context.
The calling protocol supplies `aad`. Both `aad` and plaintext are byte strings. A mismatch in either input causes decryption to fail.

```text
ENVELOPE_INFO(receiver_public, context):
    kid = KEY_ID(receiver_public)[2]
    info = CBOR({0: 9, 1: -65538, 2: kid, 3: {0: 6, 1: context}})
    return (kid, info)

ENCRYPT(context, aad, plaintext, receiver_public):
    (kid, info) = ENVELOPE_INFO(receiver_public, context)
    (enc, ciphertext) = HPKE.SealBase(receiver_public, info, aad, plaintext)
    return {0: 8, 1: -65538, 2: kid, 3: enc, 4: ciphertext}

DECRYPT(context, aad, envelope, receiver_private):
    e = strict_decode(Envelope, envelope)
    (kid, info) = ENVELOPE_INFO(public_key_of(receiver_private), context)
    require e[2] == kid and len(e[4]) >= 16
    return HPKE.OpenBase(e[3], receiver_private, info, aad, e[4])
```

Return one opaque error for any decryption failure. Protocols requiring sender authentication must sign the envelope.

For this suite, `info` adds 50 bytes to a context label shorter than 24 bytes and 51 otherwise.
Implementations must support `info` lengths through 115 bytes despite the 64-byte recommendation in RFC 9180 section 7.2.1.

## 5. One-Time Encryption Targets

The receiver signs a fresh encryption key for each message. The sender independently
establishes the expected 32-byte binding and chooses `qos/share-post/v1` or `qos/key-forward/v1`.

### Target Format

```cddl
Target = {
  0 => 10,                  ; type: TYPE_TARGET
  1 => Context,             ; the encryption context this target is for (section 6)
  2 => PublicKey,           ; ML-KEM-1024+P-384 public key (section 2)
  3 => bstr .size 32,       ; binding
}
SignedTarget = {
  0 => 11,                  ; type: TYPE_SIGNED_TARGET
  1 => Target,
  2 => Signature,           ; section 3, over the deterministic CBOR of Target
}
```

The size of a `SignedTarget` depends on the signing and encryption suites and the CBOR encoding of the context label. With ML-DSA-87, ML-KEM-1024+P-384 and `qos/share-post/v1`, it is 6,449 bytes.

### Create, verify and use a target

```text
TARGET_CONTEXT = "qos/encryption-target/v1"

NEW_TARGET(context, binding, auth_private):
    (private, public) = ML-KEM-1024+P-384.KeyGen(32 fresh bytes from the OS)
    target = {0: 10, 1: {0: 6, 1: context}, 2: PublicKey(public), 3: binding}
    signature = SIGN(TARGET_CONTEXT, CBOR(target), auth_private)
    one_time_key = (private, context, binding, KEY_ID(public_key_of(auth_private)))
    return (one_time_key, {0: 11, 1: target, 2: signature})

VERIFY_TARGET(signed_target, context, binding, auth_public):
    signed = strict_decode(SignedTarget, signed_target)
    target = signed[1]
    VERIFY(TARGET_CONTEXT, CBOR(target), CBOR(signed[2]), auth_public)
    require target[1] == {0: 6, 1: context} and target[3] == binding
    key = target[2]
    require key[1][3] == -65538
    VALIDATE_PUBLIC_KEY(key)
    return key
```

Keep the one-time key in memory only.
The sender verifies with the pinned ephemeral auth key and calls `ENCRYPT` only with the verified key, context and target AAD.

### Target AAD

Both sides use exactly the same additional authenticated data. Its length is 32 bytes
plus the encoded auth key id length (73 bytes total with ML-DSA-87).

```text
TARGET_AAD(binding, auth_key_id) = binding || CBOR(auth_key_id)

OPEN(envelope, one_time_key):
    (private, context, binding, auth_key_id) = one_time_key
    aad = TARGET_AAD(binding, auth_key_id)
    try:
        return DECRYPT(context, aad, envelope, private)
    finally:
        delete one_time_key
```

### Ephemeral key IDs

```cddl
EphemeralKeyIds = {
  0 => 15,                  ; type: TYPE_EPHEMERAL_KEY_IDS
  1 => [KeyId, KeyId],      ; the P-256 ephemeral key id (P256KeyId), then the ephemeral auth key id
}
```

The record contains exactly two key ids in this order. Its length depends on the encoded ids. With a P-256 id (44 bytes) and an ML-DSA-87 id (41 bytes), the record is 90 bytes including the 5-byte CBOR framing.

## 6. Contexts

A signature or envelope is valid only for its intended purpose.

### Context Format

```cddl
Context = {
  0 => 6,                   ; type: TYPE_CONTEXT
  1 => tstr,                ; the label
}
```

A signature carries no context. The signer and the verifier each put the Context record in `external_aad` (section 3). An envelope binds it through `info` (section 4).

### Registry

| Context | Used by |
|---|---|
| `qos/manifest-approval/v1` | Operator auth key signature: a manifest-set approval |
| `qos/share-approval/v1` | Operator auth key signature: a share-set approval at provisioning |
| `qos/key-forward-auth/v1` | Quorum Key signature on a key-forward envelope |
| `qos/encryption-target/v1` | Ephemeral auth key signature on a target |
| `qos/key-forward/v1` | Encryption to a one-time target |
| `qos/share-post/v1` | Encryption to a one-time target |

- A label uses only `a-z`, `0-9`, `.`, `/`, `-` and `_`, and is 1 to 64 characters.
- Only this crate declares labels that start with `qos/`.
- An application declares its own labels for Quorum Key signatures under its own prefix.

## 7. Encoding

`strict_decode` accepts exactly one [deterministic CBOR](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)
item matching the requested schema. Reject noncanonical input without re-encoding it.

- Require definite lengths and the shortest encodings of integers, lengths and tags.
- Require unique map keys sorted bytewise by their encodings. Reject extra or missing fields.
- Reject floats, integers below `-2^63`, invalid UTF-8, nesting deeper than 16 and simple values other than `false`, `true` and `null`.
- Allow tag 18 only around the `COSE_Sign1` in a signature. Reject all other tags.
- Each QOS map has its registered type at label 0. Nested COSE structures retain their own labels.

Use CBOR byte strings for binary values. For text, use [unpadded base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5)
and reject padding, whitespace, characters outside the alphabet and nonzero trailing bits.
Seed files use hex (section 1).

### Registries

**Object types.** The value at label 0 of every typed object.

| Type | Constant | Object | Labels | Status | Section |
|---|---|---|---|---|---|
| 1 | `TYPE_PUBLIC_KEY` | `PublicKey` | 1: `COSE_Key` | active | 2 |
| 2 | `TYPE_KEY_ID` | `KeyId`, COSE key thumbprint | 1: alg, 2: digest | active | 2 |
| 3 | `TYPE_P256_KEY_ID` | `KeyId`, SHA-256 of a legacy 130-byte P-256 public key | 1: alg (`-65540`), 2: digest | active, legacy | 2 |
| 5 | `TYPE_SIGNATURE` | Signature; `alg` in the protected header names the scheme | 1: `COSE_Sign1` (tag 18) | active | 3 |
| 6 | `TYPE_CONTEXT` | Context | 1: label | active | 6 |
| 8 | `TYPE_ENVELOPE` | Envelope; `alg` names the HPKE suite | 1: alg, 2: kid, 3: enc, 4: ciphertext | active | 4 |
| 9 | `TYPE_ENVELOPE_INFO` | `EnvelopeInfo` (HPKE `info`, never sent) | 1: alg, 2: kid, 3: Context | active | 4 |
| 10 | `TYPE_TARGET` | Target | 1: Context, 2: `PublicKey`, 3: `binding` | active | 5 |
| 11 | `TYPE_SIGNED_TARGET` | `SignedTarget` | 1: Target, 2: Signature | active | 5 |
| 15 | `TYPE_EPHEMERAL_KEY_IDS` | `EphemeralKeyIds` | 1: list of `KeyId` | active | 5 |

**Algorithms.** COSE `alg` values.

| Value | Algorithm | Where it appears | Standing |
|---|---|---|---|
| `-50` | ML-DSA-87 | `COSE_Key`, `KeyId`, protected header | RFC 9964 |
| `-65537` | ML-KEM-1024 HPKE, retired: never valid in this version | none | private use |
| `-65538` | ML-KEM-1024+P-384 HPKE (`QOS-HPKE-MLKEM1024-P384`) | `COSE_Key`, `KeyId`, Envelope, `EnvelopeInfo` | private use |
| `-65540` | legacy P-256 | `KeyId` only, never in a COSE structure | private use |

**COSE parameters.** The only COSE labels this specification uses.

| Structure | Label | Name | Value |
|---|---|---|---|
| `COSE_Key` | 1 | `kty` | 7 (AKP) |
| `COSE_Key` | 3 | `alg` | from the Algorithms table |
| `COSE_Key` | -1 | `pub` | public key bytes |
| protected header | 1 | `alg` | `-50` |
| protected header | 4 | `kid` | 32-byte digest of the signing key |
| protected header | 16 | `typ` | `application/qos-sig` |
| CBOR tag | 18 | `COSE_Sign1` | accepted only inside a Signature |

### Registry rules

- Published values never change meaning or get reused. New values may be added without changing the format version.
- Reject unknown values and values assigned to a different object. Context labels are listed in section 6.
- Keep deprecated values readable wherever backward compatibility is claimed. Removal requires a new version of the enclosing format, such as a new object type or envelope `alg`.
- All current labels are required. Any future optional label must define what its absence means.

## 8. Test Vectors

[`vectors.json`](vectors.json) contains the key scheme vectors and PCR commitment inputs.

Vector signatures are deterministic (FIPS 204 deterministic variant, OpenSSL `deterministic:1`), so the bytes repeat. Production signing is hedged. The one-time target key and the ML-KEM-1024+P-384 encapsulation also use fixed randomness; a real receiver and sender use fresh randomness.

`tests/vectors/generate.py` computes every value with OpenSSL 4.1.0 or later, the Python standard library and the Python `cryptography` package, which also verifies each signature. To regenerate the file, run from `tests/vectors`:

```text
python3 -I generate.py /path/to/openssl > ../../vectors.json
```
