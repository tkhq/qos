# QOS Key Set Specification

This document specifies the key schemes of the QOS Key Set, the post-quantum successor to the `qos_p256` keys. It defines the Quorum Key, the per-boot ephemeral auth key, the Operator auth key, and the one-time keys that receive encrypted data. The `qos_key_set` crate is the canonical implementation.

## Overview

A QOS Key Set has two algorithms and four kinds of key:

1. **Quorum Key** - ML-DSA-87 signing key, derived from the quorum seed
2. **Ephemeral Auth Key** - ML-DSA-87 signing key, derived from the ephemeral seed of one boot
3. **Operator Auth Key** - ML-DSA-87 signing key, derived from an operator seed
4. **One-Time Encryption Target** - ML-KEM-1024+P-384 key from fresh randomness, used for one message

- A key either signs or receives encrypted data, never both.
- There is no long-lived encryption key. A sender encrypts only to a one-time target that an ephemeral auth key signed (section 5).
- Every signature and ciphertext is bound to a context label (section 6).
- Keys and signatures are COSE structures (`COSE_Key`, `COSE_Sign1`) in deterministic CBOR, and every object is a typed map (section 7).
- Legacy P-256 keys have their own key id format. The [boot protocol](../../docs/post_quantum_boot.md) defines how QOS uses these keys alongside post-quantum keys.

## 1. Seeds and Derivation

### Purpose

A seed is 32 secret bytes. Each signing key derives from one seed, so only seeds are stored, shared or forwarded.

### Algorithm

- **KDF**: [HKDF-SHA512](https://www.rfc-editor.org/rfc/rfc5869)
- **Seed Size**: 32 bytes
- **Output Size**: 32 bytes

### Constants

```text
SALT = b"qos_key_set/v1"
INFO = b"qos_key_set/v1/info"
```

### Labels

Each kind of seed uses only its own label.

| Seed | Label | Output |
|---|---|---|
| Quorum seed | `b"qos_key_set/v1/quorum/ml-dsa-87"` | ML-DSA-87 key generation seed |
| Ephemeral seed | `b"qos_key_set/v1/ephemeral/ml-dsa-87"` | ML-DSA-87 key generation seed |
| Operator seed | `b"qos_key_set/v1/operator/ml-dsa-87"` | ML-DSA-87 key generation seed |

### Operations

#### Derive

```text
DERIVE(seed, label) -> secret

Input:
  seed: 32-byte seed
  label: byte string from the Labels table

Output:
  secret: 32-byte derived secret

Process:
  1. prk = HKDF-Extract-SHA512(salt=SALT, ikm=seed)
  2. info = INFO || u32_be(len(label)) || label
  3. secret = HKDF-Expand-SHA512(prk, info, length=32)
  4. Return secret
```

#### Generate Signing Key

```text
SIGNING_KEY(seed, label) -> (private_key, public_key)

Input:
  seed: 32-byte seed
  label: byte string from the Labels table

Output:
  private_key: ML-DSA-87 private key (kept in memory only)
  public_key: ML-DSA-87 public key (2592 bytes)

Process:
  1. xi = DERIVE(seed, label)
  2. (public_key, private_key) = ML-DSA-87.KeyGen_internal(xi)   // FIPS 204
  3. Return (private_key, public_key)
```

### Seed Files

A seed file is a typed prefix and the seed in lowercase hex, with at most one trailing newline.

| Seed | File content |
|---|---|
| Ephemeral seed | `eph-seed-v1:` + 64 hex characters |
| Operator seed | `op-seed-v1:` + 64 hex characters |
| Quorum seed | 64 hex characters, no prefix (unchanged from `qos_p256`) |

A loader rejects a file whose prefix does not match the kind it loads.

## 2. Public Keys and Key IDs

### Purpose

A public key has one byte form. A key id names that form. Manifests, attestation documents and headers carry key ids.

### Algorithm

- **Key Format**: [COSE_Key](https://www.rfc-editor.org/rfc/rfc9052#section-7) with key type `AKP` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), inside a typed key record
- **Digest**: [COSE Key Thumbprint](https://www.rfc-editor.org/rfc/rfc9679) with SHA-256

### Constants

| Algorithm | `alg` | Text name | Public key size |
|---|---|---|---|
| ML-DSA-87 | `-50` | `ml-dsa-87` | 2592 bytes |
| ML-KEM-1024+P-384 HPKE | `-65538` (private use) | `ml-kem-1024-p384` | 1665 bytes |
| Legacy P-256 (key ids only) | `-65540` (private use) | `p256` | 130 bytes (`qos_p256` encoding, no `COSE_Key`) |

```text
KTY_AKP              = 7
TYPE_PUBLIC_KEY      = 1
TYPE_KEY_ID          = 2      // COSE key thumbprint
TYPE_P256_KEY_ID     = 3      // SHA-256 of a legacy 130-byte P-256 public key
```

### Public Key Format

Deterministic CBOR (section 7):

```cddl
PublicKey = {
  0 => 1,                   ; type: TYPE_PUBLIC_KEY
  1 => {
    1 => 7,                 ; kty: AKP
    3 => -50 / -65538,      ; alg, from the Constants table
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

The text form, for logs and the CLI, is `text_name(alg) || ":" || base64url(digest)`. A parser rejects a type and alg pair that is not in this CDDL.

### Operations

#### Key ID

```text
KEY_ID(public_key) -> key_id

Input:
  public_key: PublicKey

Output:
  key_id: KeyId; text form such as "ml-dsa-87:ZpCJiQy077mFikf9E3CspJ6-cpe70tj28CF9styi7O8"

Process:
  1. bytes = deterministic CBOR of the inner COSE_Key { 1: 7, 3: alg, -1: pub }
  2. digest = SHA-256(bytes)                      // the RFC 9679 thumbprint
  3. Return KeyId { type = TYPE_KEY_ID, alg = public_key.alg, digest }
```

```text
P256_KEY_ID(p256_public) -> key_id

Input:
  p256_public: the 130-byte qos_p256 public key

Process:
  1. Return KeyId { type = TYPE_P256_KEY_ID, alg = -65540, digest = SHA-256(p256_public) }
```

#### Parse Public Key

```text
PARSE_PUBLIC_KEY(bytes, pinned_id) -> public_key

Input:
  bytes: CBOR bytes
  pinned_id: KeyId that the caller already trusts

Output:
  public_key: PublicKey, or error

Process:
  1. Decode bytes with the strict decoder (section 7)
  2. Reject unless the record has exactly labels 0 and 1, and type == TYPE_PUBLIC_KEY
  3. Reject unless the COSE_Key has exactly labels 1, 3 and -1, and kty == KTY_AKP
  4. Reject an alg that is not in the Constants table
  5. Reject a pub that is not a byte string of the size for alg
  6. For ML-KEM-1024+P-384, run the FIPS 203 encapsulation key check on the first 1568 bytes and
     reject unless the last 97 bytes are an uncompressed P-384 point on the curve
  7. Reject if KEY_ID(public_key) != pinned_id
  8. Return public_key
```

A public key loads only against a pinned id.

## 3. ML-DSA-87 Signatures

### Purpose

The Quorum Key, the ephemeral auth key and the Operator auth key sign with ML-DSA-87.

### Algorithm

- **Signature Scheme**: ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), security category 5
- **Signature Generation**: Hedged, with an empty FIPS 204 context string
- **Signature Size**: 4627 bytes
- **Signature Format**: [COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2), tagged, with a detached payload, inside a typed signature record

### Constants

```text
ALG            = -50
TYP            = "application/qos-sig"
TYPE_SIGNATURE = 5
TYPE_CONTEXT   = 6
```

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
Context = { 0 => 6, 1 => tstr }  ; section 6
```

The payload is detached: the message always travels beside the signature.

### Operations

#### Sign

```text
SIGN(context, message, private_key) -> signature

Input:
  context: context label for a signing key of this role
  message: arbitrary-length byte string
  private_key: ML-DSA-87 private key

Output:
  signature: Signature

Process:
  1. protected = deterministic CBOR of Header { kid = digest of the signing key }
  2. aad = deterministic CBOR of Context { 0: TYPE_CONTEXT, 1: context }
  3. to_sign = deterministic CBOR of [ "Signature1", protected, aad, message ]   // all three as byte strings
  4. signature_bytes = ML-DSA-87.Sign(private_key, to_sign, ctx = "")
  5. Return Signature { 0: TYPE_SIGNATURE, 1: 18([ protected, {}, nil, signature_bytes ]) }
```

#### Verify

```text
VERIFY(context, message, signature, public_key) -> result

Input:
  context: context label that the verifier expects
  message: arbitrary-length byte string
  signature: CBOR bytes of a Signature
  public_key: ML-DSA-87 public key, already checked against a pinned id

Output:
  result: success or error

Process:
  1. Decode with the strict decoder. Reject unless type == TYPE_SIGNATURE, tag 18, four items,
     a protected header that decodes with the strict decoder to exactly the Header labels
     (alg ALG, a 32-byte kid, typ TYP), an empty unprotected map, payload nil and a 4627-byte signature
  2. expected = deterministic CBOR of Header { kid = digest of public_key }
  3. Reject unless the protected bytes equal expected
  4. aad = deterministic CBOR of Context { 0: TYPE_CONTEXT, 1: context }
  5. to_verify = deterministic CBOR of [ "Signature1", expected, aad, message ]
  6. Perform ML-DSA-87 verification of the signature bytes over to_verify
  7. Return success if valid, error otherwise
```

The verifier builds the header and the context record itself. It never takes the algorithm, the key or the context from the received signature.

## 4. ML-KEM-1024+P-384 HPKE

### Purpose

Encryption to a one-time target with ML-KEM-1024+P-384 and AES-GCM-256.

### Algorithm

[HPKE](https://www.rfc-editor.org/rfc/rfc9180) in base mode only:

- **KEM**: MLKEM1024-P384 ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)), HPKE KEM id `0x0051`: ML-KEM-1024 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) and P-384 ECDH, combined with SHA3-256
- **KDF**: HKDF-SHA384, HPKE KDF id `0x0002`
- **AEAD**: AES-GCM-256, HPKE AEAD id `0x0002`
- **Private Key**: 32-byte seed
- **Public Key and Encapsulation Size**: 1665 bytes (1568 bytes of ML-KEM-1024, then a 97-byte uncompressed P-384 point)
- **Tag Size**: 16 bytes

### Constants

```text
ALG                = -65538     // private use; text name "QOS-HPKE-MLKEM1024-P384"
TYPE_ENVELOPE      = 8
TYPE_ENVELOPE_INFO = 9
```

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

### Operations

#### Encrypt

```text
ENCRYPT(context, aad, plaintext, receiver_public) -> envelope

Input:
  context: context label for encryption
  aad: byte string supplied by the calling protocol
  plaintext: arbitrary-length byte string
  receiver_public: ML-KEM-1024+P-384 public key (1665 bytes)

Output:
  envelope: Envelope

Process:
  1. kid = digest of receiver_public (section 2)
  2. info = deterministic CBOR of EnvelopeInfo { ALG, kid, Context { context } }
  3. (enc, ciphertext) = HPKE.SealBase(receiver_public, info, aad, plaintext)
  4. Return Envelope { 0: TYPE_ENVELOPE, 1: ALG, 2: kid, 3: enc, 4: ciphertext }
```

#### Decrypt

```text
DECRYPT(context, aad, envelope, receiver_private) -> plaintext

Input:
  context: context label that the receiver expects
  aad: byte string supplied by the calling protocol
  envelope: CBOR bytes of an Envelope
  receiver_private: ML-KEM-1024+P-384 private key

Output:
  plaintext: decrypted message

Process:
  1. Decode with the strict decoder. Reject unless type == TYPE_ENVELOPE, the labels are exactly 0 to 4,
     enc is 1665 bytes and ciphertext is at least 16 bytes
  2. Reject unless alg == ALG and kid is the digest of the receiver key
  3. info = deterministic CBOR of EnvelopeInfo { ALG, kid, Context { context } }
  4. plaintext = HPKE.OpenBase(enc, receiver_private, info, aad, ciphertext)
  5. Return plaintext (or one opaque error if any step fails)
```

`info` holds what this crate sets for every envelope. `aad` holds what the calling protocol adds. A mismatch in either makes decryption fail.

`info` is 50 bytes plus the context label (51 plus the label from 24 characters), so at most 115 bytes. RFC 9180 section 7.2.1 recommends a limit of 64 bytes, so an implementation of this specification must accept an `info` of at least 115 bytes.

The envelope does not authenticate the sender. A protocol that needs sender authentication signs the envelope.

## 5. One-Time Encryption Targets

### Purpose

For each message the receiver makes a fresh ML-KEM-1024+P-384 key, signs it with its ephemeral auth key, opens one envelope with it and deletes it.

### Constants

```text
TARGET_CONTEXT     = "qos/encryption-target/v1"
TYPE_TARGET        = 10
TYPE_SIGNED_TARGET = 11
```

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

The calling protocol supplies the 32-byte binding. The sender checks it against an independently established value.

A `SignedTarget` is 6,352 bytes with the context `qos/share-post/v1`. Each extra label character adds one byte.

### Operations

#### New Target

```text
NEW_TARGET(context, binding, auth_private) -> (one_time_key, signed_target)

Input:
  context: encryption context ("qos/share-post/v1" or "qos/key-forward/v1")
  binding: 32 bytes
  auth_private: ML-DSA-87 private key of the ephemeral auth key

Output:
  one_time_key: ML-KEM-1024+P-384 private key, held in memory only
  signed_target: SignedTarget

Process:
  1. Generate an ML-KEM-1024+P-384 key pair from a 32-byte seed of operating system randomness
  2. target = Target { Context { context }, PublicKey of the public key, binding }
  3. signature = SIGN(TARGET_CONTEXT, deterministic CBOR of target, auth_private)
  4. Return (the private key, SignedTarget { target, signature })
```

#### Verify Target

```text
VERIFY_TARGET(signed_target, context, binding, auth_public) -> receiver_public

Input:
  signed_target: CBOR bytes of a SignedTarget
  context: encryption context that the sender intends
  binding: 32 bytes that the sender trusts
  auth_public: ML-DSA-87 ephemeral auth key, already checked against a pinned id

Output:
  receiver_public: ML-KEM-1024+P-384 public key, or error

Process:
  1. Decode with the strict decoder and check the SignedTarget and Target schemas.
     The target's bytes inside the input are its deterministic CBOR
  2. VERIFY(TARGET_CONTEXT, those bytes, signature, auth_public)
  3. Reject unless the target's context label == context
  4. Reject unless target.binding == binding
  5. Parse target.key as an ML-KEM-1024+P-384 PublicKey (section 2, steps 2 to 6)
  6. Return target.key
```

#### Open

```text
OPEN(envelope, one_time_key) -> plaintext

Process:
  1. aad = TARGET_AAD(the binding of the target, KeyId of the auth key that signed it)
  2. plaintext = DECRYPT(the context of one_time_key, aad, envelope, one_time_key)
  3. Delete one_time_key, whether or not step 2 succeeded
  4. Return plaintext
```

### Target AAD

Every envelope to a one-time target uses this AAD. Both sides build it from the target itself; the calling protocol adds nothing.

```text
TARGET_AAD(binding, auth_key_id) = binding || deterministic CBOR of auth_key_id      32 + 41 bytes

  binding:     the 32-byte binding of the target
  auth_key_id: the KeyId of the ephemeral auth key that signed the target
```

### Ephemeral key IDs

```cddl
EphemeralKeyIds = {
  0 => 15,                  ; type: TYPE_EPHEMERAL_KEY_IDS
  1 => [KeyId, KeyId],      ; the P-256 ephemeral key id (P256KeyId), then the ML-DSA-87 auth key id
}
```

The 90-byte record always contains the P-256 key id first and the ML-DSA-87 auth key id second.

## 6. Contexts

### Purpose

A context is a text label that binds a signature or an envelope to one purpose. An output made for one context never verifies or decrypts for another.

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

- **CBOR**: every object is deterministic CBOR ([RFC 8949 section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)): definite lengths, shortest integers, lengths and tags, map keys sorted by the bytewise order of their encodings. The decoder accepts exactly one data item and rejects any input that is not already in this form; it does not re-encode. It also rejects duplicate map keys, floats, simple values other than `false`, `true` and `null`, negative integers below `-2^63`, text that is not UTF-8, nesting deeper than 16, and a tag at any position where the object's schema has none. In this specification the only tag is 18, around the `COSE_Sign1` of a Signature.
- **Typed objects**: every object this specification defines is a CBOR map with a `type` member at label 0. COSE structures (`COSE_Key`, `COSE_Sign1` and its protected header) keep their own registered labels and sit inside a typed object. The registries below list every value this specification uses.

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

**HPKE suite.** KEM `0x0051` (MLKEM1024-P384), KDF `0x0002` (HKDF-SHA384), AEAD `0x0002` (AES-256-GCM).

**Contexts.** The context labels are listed in section 6.

**Rules for every registry.**

- A value never changes meaning once published, and is never reused.
- A later version may add a value without a new format version. Adding is the only change.
- A deprecated value keeps its meaning and stays readable where a version claims backward compatibility. A version removes it only with a new version of the format that carries it, such as a new object type or a new envelope `alg`.
- A decoder rejects an unknown value, a value of another object, an unknown label and a missing label. Each parser accepts only its own values: the `KeyId` parser only 2 and 3, the Envelope parser only 8, and so on.
- A new optional label must define its meaning when absent. No object has an optional label today.

- **Binary values**: CBOR byte strings. Where text is required (text key ids, JSON, logs), base64url without padding ([RFC 4648 section 5](https://www.rfc-editor.org/rfc/rfc4648#section-5)). A decoder rejects padding, characters outside the alphabet, whitespace and non-zero trailing bits.
- **Seeds**: lowercase hex (section 1).

## 8. Test Vectors

[`vectors.json`](vectors.json) contains the key scheme vectors and the inputs shared with the [boot protocol](../../docs/post_quantum_boot.md#test-vectors).

Vector signatures are deterministic (FIPS 204 deterministic variant, OpenSSL `deterministic:1`), so the bytes repeat. Production signing is hedged. The one-time target key and the ML-KEM-1024+P-384 encapsulation also use fixed randomness; a real receiver and sender use fresh randomness.

`tests/vectors/generate.py` computes every value with OpenSSL 4.1.0 or later, the Python standard library and the Python `cryptography` package, which also verifies each signature. To regenerate the file, run from `tests/vectors`:

```text
python3 -I generate.py /path/to/openssl > ../../vectors.json
```
