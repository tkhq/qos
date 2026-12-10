# QOS Key Set Specification

This document provides a formal specification for the cryptographic key schemes of the QOS Key Set.

The QOS Key Set is the post-quantum successor to the keys of `qos_p256`. It defines the Quorum Key, the per-boot ephemeral auth key, the Operator auth key, and the one-time keys that receive encrypted data.

The canonical implementation lives in this crate (`qos_key_set`).

## Overview

A QOS Key Set has two algorithms and four kinds of key:

1. **Quorum Key** - ML-DSA-87 signing key, derived from the quorum seed
2. **Ephemeral Auth Key** - ML-DSA-87 signing key, derived from the ephemeral seed of one boot
3. **Operator Auth Key** - ML-DSA-87 signing key, derived from an operator seed
4. **One-Time Encryption Target** - ML-KEM-1024 key from fresh randomness, used for one message

_Note:_ A key either signs or receives encrypted data, never both.
_Note:_ There is no long-lived encryption key. A sender encrypts only to a one-time target that an auth key has signed. See One-Time Encryption Targets.
_Note:_ Every signature and every ciphertext is bound to a context label. See Contexts.
_Note:_ Keys and signatures are JOSE objects (JWK, JWS) written as QOS canonical JSON. See Encoding.

## 1. Seeds and Derivation

### Purpose

A seed is 32 secret bytes. Each signing key is derived from one seed, so only the seed is ever stored, shared or forwarded.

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

A seed file is a typed prefix followed by the seed in lowercase hex. At most one trailing newline is allowed. The quorum key file keeps the `qos_p256` rules: surrounding whitespace is ignored, and the hex may have a `0x` prefix and either case.

| Seed | File content |
|---|---|
| Ephemeral seed | `eph-seed-v1:` + 64 hex characters |
| Operator seed | `op-seed-v1:` + 64 hex characters |
| Quorum seed | 64 hex characters, no prefix (unchanged from `qos_p256`) |

A loader rejects a file whose prefix does not match the kind it loads.

## 2. Public Keys and Key IDs

### Purpose

A public key has one byte form. A key id is a short name for that form, and it is what manifests, attestation documents and headers carry.

### Algorithm

- **Key Format**: [JWK](https://www.rfc-editor.org/rfc/rfc7517) with key type `AKP` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964))
- **Digest**: [JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638) with SHA-256

### Constants

| Algorithm | `alg` | Text name | Public key size |
|---|---|---|---|
| ML-DSA-87 | `"ML-DSA-87"` | `ml-dsa-87` | 2592 bytes |
| ML-KEM-1024 HPKE | `"QOS-HPKE-ML-KEM-1024"` | `ml-kem-1024` | 1568 bytes |

### Public Key Format

Serialized using QOS canonical JSON, with exactly three members:

```text
PublicKey {
  "alg": string,   // from the Constants table
  "kty": "AKP",
  "pub": string,   // base64url of the public key bytes
}
```

### Operations

#### Key ID

```text
KEY_ID(public_key) -> key_id

Input:
  public_key: PublicKey

Output:
  key_id: text, for example "ml-dsa-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs"

Process:
  1. bytes = QOS canonical JSON of public_key
  2. digest = SHA-256(bytes)
  3. kid = base64url(digest)                      // 43 characters
  4. Return text_name(public_key.alg) || ":" || kid
```

#### Parse Public Key

```text
PARSE_PUBLIC_KEY(json, pinned_id) -> public_key

Input:
  json: JSON text
  pinned_id: key id that the caller already trusts

Output:
  public_key: PublicKey, or error

Process:
  1. Parse json. Reject any member other than alg, kty, pub, and any duplicate member
  2. Reject an alg that is not in the Constants table
  3. Reject a pub whose decoded length differs from the size for alg
  4. For ML-KEM-1024, run the FIPS 203 encapsulation key check
  5. Reject if KEY_ID(public_key) != pinned_id
  6. Return public_key
```

_Note:_ There is no way to load a public key without a pinned id.

## 3. ML-DSA-87 Signatures

### Purpose

Digital signatures for authentication using ML-DSA-87. The Quorum Key, the ephemeral auth key and the Operator auth key all use this scheme.

### Algorithm

- **Signature Scheme**: ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), security category 5
- **Signature Generation**: Hedged, with an empty FIPS 204 context string
- **Signature Size**: 4627 bytes
- **Signature Format**: [JWS](https://www.rfc-editor.org/rfc/rfc7515) compact serialization with a detached payload

### Constants

```text
TYP = "qos-sig"
```

### Signature Format

```text
Signature = base64url(header) || ".." || base64url(signature_bytes)

Header {            // QOS canonical JSON, exactly these five members
  "alg": "ML-DSA-87",
  "crit": ["ctx"],
  "ctx": string,    // context label
  "kid": string,    // base64url digest of the signing key (section 2)
  "typ": "qos-sig",
}
```

The message is not part of the signature. It always travels beside it.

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
  1. header = QOS canonical JSON of Header { ctx = context, kid = kid of the signing key }
  2. signing_input = ASCII(base64url(header) || "." || base64url(message))
  3. signature_bytes = ML-DSA-87.Sign(private_key, signing_input, ctx = "")
  4. Return base64url(header) || ".." || base64url(signature_bytes)
```

#### Verify

```text
VERIFY(context, message, signature, public_key) -> result

Input:
  context: context label that the verifier expects
  message: arbitrary-length byte string
  signature: Signature
  public_key: ML-DSA-87 public key, already checked against a pinned id

Output:
  result: success or error

Process:
  1. Split signature on "." into three parts. Reject unless the middle part is empty
  2. expected = QOS canonical JSON of Header { ctx = context, kid = kid of public_key }
  3. Reject unless the first part equals base64url(expected)
  4. signing_input = ASCII(base64url(expected) || "." || base64url(message))
  5. Perform ML-DSA-87 verification of the third part over signing_input
  6. Return success if valid, error otherwise
```

_Note:_ The verifier builds the header itself. It never takes the algorithm, the key or the context from the received header.

## 4. ML-KEM-1024 HPKE

### Purpose

Public key encryption to a one-time target using ML-KEM-1024 key encapsulation combined with AES-GCM-256 authenticated encryption.

### Algorithm

[HPKE](https://www.rfc-editor.org/rfc/rfc9180) in base mode:

- **KEM**: ML-KEM-1024 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), HPKE KEM id `0x0042`
- **KDF**: HKDF-SHA256, HPKE KDF id `0x0001`
- **AEAD**: AES-GCM-256, HPKE AEAD id `0x0002`
- **Encapsulation Size**: 1568 bytes
- **Tag Size**: 16 bytes

### Constants

```text
ALG = "QOS-HPKE-ML-KEM-1024"
ENVELOPE_LABEL = "qos_key_set/v1/envelope"
```

### Envelope Format

Serialized using QOS canonical JSON, with exactly four members:

```text
Envelope {
  "alg": "QOS-HPKE-ML-KEM-1024",
  "ciphertext": string,   // base64url of the ciphertext with 16-byte auth tag
  "enc": string,          // base64url of the ML-KEM-1024 ciphertext (1568 bytes)
  "kid": string,          // base64url digest of the receiver key (section 2)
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
  receiver_public: ML-KEM-1024 public key (1568 bytes)

Output:
  envelope: Envelope

Process:
  1. kid = base64url digest of receiver_public
  2. info = QOS canonical JSON of [ENVELOPE_LABEL, ALG, kid, context]
  3. (enc, ciphertext) = HPKE.SealBase(receiver_public, info, aad, plaintext)
  4. Return Envelope { ALG, ciphertext, enc, kid }
```

#### Decrypt

```text
DECRYPT(context, aad, envelope, receiver_private) -> plaintext

Input:
  context: context label that the receiver expects
  aad: byte string supplied by the calling protocol
  envelope: Envelope
  receiver_private: ML-KEM-1024 private key

Output:
  plaintext: decrypted message

Process:
  1. Parse Envelope. Reject any other member and any duplicate member
  2. Reject unless alg == ALG and kid is the digest of the receiver key
  3. info = QOS canonical JSON of [ENVELOPE_LABEL, ALG, kid, context]
  4. plaintext = HPKE.OpenBase(enc, receiver_private, info, aad, ciphertext)
  5. Return plaintext (or one opaque error if any step fails)
```

_Note:_ `info` holds what this crate sets for every envelope. `aad` holds what the calling protocol adds. A mismatch in either makes decryption fail.
_Note:_ The envelope does not authenticate the sender. A protocol that needs that signs the envelope.

## 5. One-Time Encryption Targets

### Purpose

A receiver never publishes a long-lived encryption key. For each message it makes a fresh ML-KEM-1024 key, signs it with its auth key, opens one envelope with it and deletes it.

### Constants

```text
TARGET_CONTEXT = "qos/encryption-target/v1"
```

### Target Format

Serialized using QOS canonical JSON:

```text
Target {
  "context": string,         // the encryption context this target is for
  "key": PublicKey,          // ML-KEM-1024 public key (section 2)
  "manifest_hash": string,   // base64url of the 32-byte binding
}

SignedTarget {
  target: Target,
  signature: Signature,      // section 3, over the QOS canonical JSON of target
}
```

The binding is the hash of the manifest that the receiver runs under.

### Operations

#### New Target

```text
NEW_TARGET(context, binding, auth_private) -> (one_time_key, signed_target)

Input:
  context: encryption context ("qos/share-post/v1" or "qos/key-forward/v1")
  binding: 32 bytes
  auth_private: ML-DSA-87 private key of the ephemeral or Operator auth key

Output:
  one_time_key: ML-KEM-1024 private key, held in memory only
  signed_target: SignedTarget

Process:
  1. Generate an ML-KEM-1024 key pair from operating system randomness
  2. target = Target { context, key = the public key, manifest_hash = base64url(binding) }
  3. signature = SIGN(TARGET_CONTEXT, QOS canonical JSON of target, auth_private)
  4. Return (the private key, SignedTarget { target, signature })
```

#### Verify Target

```text
VERIFY_TARGET(signed_target, context, binding, auth_public) -> receiver_public

Input:
  signed_target: SignedTarget
  context: encryption context that the sender intends
  binding: 32 bytes that the sender trusts
  auth_public: ML-DSA-87 public key, already checked against a pinned id

Output:
  receiver_public: ML-KEM-1024 public key, or error

Process:
  1. Parse target into the Target schema and serialize it again as QOS canonical JSON
  2. VERIFY(TARGET_CONTEXT, those bytes, signature, auth_public)
  3. Reject unless target.context == context
  4. Reject unless target.manifest_hash == base64url(binding)
  5. Parse target.key as an ML-KEM-1024 PublicKey (section 2, steps 1 to 4)
  6. Return target.key
```

#### Open

```text
OPEN(aad, envelope, one_time_key) -> plaintext

Process:
  1. plaintext = DECRYPT(the context of one_time_key, aad, envelope, one_time_key)
  2. Delete one_time_key, whether or not step 1 succeeded
  3. Return plaintext
```

### Enclave Targets

For a target that an enclave issues, the sender makes these checks in order before it encrypts:

1. The attestation document verifies.
2. Its `public_key` field equals the key id of the received ephemeral auth key.
3. Its `user_data` field equals the approved manifest hash.
4. `VERIFY_TARGET` succeeds with that auth key, the intended context and the approved manifest hash.

The sender then encrypts with:

```text
aad = manifest_hash || UTF-8(key id of the ephemeral auth key)
```

## 6. Contexts

### Purpose

A context is a text label that binds a signature or an envelope to one purpose. An output made for one context never verifies or decrypts for another.

### Registry

| Context | Used by |
|---|---|
| `qos/manifest-approval/v1` | Operator auth key signature |
| `qos/share-post-auth/v1` | Share Set member signature on a share post |
| `qos/key-forward-auth/v1` | Quorum Key signature on a key-forward envelope |
| `qos/encryption-target/v1` | Ephemeral or Operator auth key signature on a target |
| `qos/key-forward/v1` | Encryption to a one-time target |
| `qos/share-post/v1` | Encryption to a one-time target |

- A label uses only `a-z`, `0-9`, `.`, `/`, `-` and `_`.
- Only this crate declares labels that start with `qos/`.
- An application declares its own labels for Quorum Key signatures under its own prefix.

## 7. Encoding

- **JSON**: every object is QOS canonical JSON: members sorted, no whitespace. A reader parses received JSON into the object's schema and serializes it again before it hashes or verifies.
- **Binary values**: base64url without padding ([RFC 4648 section 5](https://www.rfc-editor.org/rfc/rfc4648#section-5)). A decoder rejects padding, characters outside the alphabet, whitespace and non-zero trailing bits.
- **Seeds**: lowercase hex (section 1).

## 8. Test Vectors

Long values show their length and SHA-256. The data file `vectors.json` has the full values. `tests/vectors/generate.py` regenerates it with OpenSSL 4.1.0, an implementation independent of this crate's backend; the crate's tests reproduce every vector. Signatures in the vectors are deterministic so that the bytes repeat; production signing is hedged.

### Derivation

Seed: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

| Label | Output |
|---|---|
| `qos_key_set/v1/quorum/ml-dsa-87` | `b1a0dea448ee8831b49f387133c72d7d2ebd86cd362730fbc161ba19a09b0851` |
| `qos_key_set/v1/ephemeral/ml-dsa-87` | `3ccea9fdfad6739e842b417b72f0b169247b5ddf7248bda28ea3a74f76100de0` |
| `qos_key_set/v1/operator/ml-dsa-87` | `af86ed383e5236b1b68a6bfccb06f95aac37bc90fa654f7c9181773125b7d2f2` |

### Signing Keys and Key IDs

| | Quorum Key | Ephemeral Auth Key |
|---|---|---|
| Public key | 2592 bytes, SHA-256 `8801144ec395dc135d9dbf464d252d98b180ac7ae8ce6bbe4f02172ab174a1cf` | 2592 bytes, SHA-256 `a4a2595baa0c9e691c3238581f8dc90bd409ba4dd2eb8cadf71726b7e9087c7e` |
| Public key JSON | 3,496 characters, starts `{"alg":"ML-DSA-87","kty":"AKP","pub":"gMLlNcuy1wjRdr8DA04bLb` | 3,496 characters, starts `{"alg":"ML-DSA-87","kty":"AKP","pub":"FOQwrsO4-b_XgLoSGhkvjz` |
| Key id | `ml-dsa-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs` | `ml-dsa-87:caJJPeQjEpj15r-IRwU2QtvPc__51rKiAlR5jotyYU4` |

### One-Time Target Key

A real target comes from fresh randomness. This vector uses a fixed FIPS 203 seed (`d || z`).

| | Value |
|---|---|
| FIPS 203 seed | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f` |
| Public key | 1568 bytes, SHA-256 `b88cea32bb54ed0f4224e9a3d9256a636505c22e339d1e1dbba7307a82823bc0` |
| Public key JSON | 2,142 characters, starts `{"alg":"QOS-HPKE-ML-KEM-1024","kty":"AKP","pub":"WRFChLZBzrg` |
| Key id | `ml-kem-1024:Q3AnwnpRwPivGLoK2XuMtd3KbRtpEQEUecEW9iTv_4U` |

### Signature

| | Value |
|---|---|
| Key | Quorum Key |
| Context | `qos/key-forward-auth/v1` |
| Message | `qos_key_set test message 001` (ASCII) |
| Header | `{"alg":"ML-DSA-87","crit":["ctx"],"ctx":"qos/key-forward-auth/v1","kid":"tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs","typ":"qos-sig"}` |
| Signing input | `eyJhbGciOiJNTC1EU0EtODciLCJjcml0IjpbImN0eCJdLCJjdHgiOiJxb3Mva2V5LWZvcndhcmQtYXV0aC92MSIsImtpZCI6InRnOTR0clRlWmhYOWRCdWZHSmEwaEh1WG9RWGI1Ul8xUDN0dWhEbEt0R3MiLCJ0eXAiOiJxb3Mtc2lnIn0.cW9zX2tleV9zZXQgdGVzdCBtZXNzYWdlIDAwMQ` |
| Signature bytes | 4627 bytes, SHA-256 `e817d6f25e06dc451ce357427c4eda1d06ff3500f5b1b895e9c404b2cbf435d4` |
| Signature | 6,351 characters, SHA-256 `2e70c3969c162c1fc4580e701f297427101701d39c2bdc9322f5f6ef5937b2b1` |

| Case | Result |
|---|---|
| Same key, context and message | success |
| Context `qos/key-forward/v1` | error |
| Message `qos_key_set test message 002` | error |
| Ephemeral Auth Key | error |

### Signed Target

| | Value |
|---|---|
| Context | `qos/share-post/v1` |
| Binding | `078ca20d9ba0c9976065dcd1f90289694cb15c89a60db34b4f4f8f39fed06883` (SHA-256 of the ASCII text `qos_key_set example manifest`) |
| Key | One-Time Target Key above |
| Target JSON | 2,242 characters, SHA-256 `cec52bc8c982f1ffede849b87b35d5ff2b1e7d944b09458ae71b4671e3cfcb34` |
| Target JSON starts | `{"context":"qos/share-post/v1","key":{"alg":"QOS-HPKE-ML-KEM-1024","kty":"AKP","pub":"WRFC` |
| Signing key | Ephemeral Auth Key |
| Signature | 6,352 characters, SHA-256 `3efd8322b69f6fc93bd1116a8760bb44a2fa58f7adcce11e34af55b78c74da62` |

| Case | Result |
|---|---|
| The target above | success |
| The same target with context `qos/key-forward/v1` | error |

### Envelope Inputs

| | Value |
|---|---|
| `info` | `["qos_key_set/v1/envelope","QOS-HPKE-ML-KEM-1024","Q3AnwnpRwPivGLoK2XuMtd3KbRtpEQEUecEW9iTv_4U","qos/share-post/v1"]` |
| `aad` (hex) | `078ca20d9ba0c9976065dcd1f90289694cb15c89a60db34b4f4f8f39fed068836d6c2d6473612d38373a63614a4a5065516a45706a3135722d495277553251747650635f5f3531724b69416c52356a6f7479595534` |

### Envelope

An envelope to the One-Time Target Key, with the inputs above. The ML-KEM-1024 encapsulation uses fixed FIPS 203 randomness `m`; a real one uses fresh randomness.

| | Value |
|---|---|
| Encapsulation randomness | `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f` |
| Shared secret | `f4b12e9d1fa9fb0422993b016262908615502af8bfec2125b8873fd7de4fd88e` |
| Plaintext | `qos_key_set test share 001` (ASCII) |
| Envelope JSON | 2,254 characters, SHA-256 `694da257456ea9bd6b42890c81b4928f238990d87d19f7a30176710d28fa6b21` |

| Case | Result |
|---|---|
| The envelope above, with the One-Time Target Key | the plaintext |
| One changed byte in `enc` | error |

### Seed Files

| Input | Loaded as | Result |
|---|---|---|
| `eph-seed-v1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | ephemeral seed | accept |
| `eph-seed-v1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n` | ephemeral seed | accept |
| `op-seed-v1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | ephemeral seed | reject: prefix of another kind |
| `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | ephemeral seed | reject: no prefix |
| `eph-seed-v1:000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F` | ephemeral seed | reject: uppercase hex |
| `eph-seed-v1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n\n` | ephemeral seed | reject: two trailing newlines |
| `eph-seed-v1:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | ephemeral seed | reject: 62 hex characters |
| `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | quorum seed | accept |

### Base64url

| Input | Result |
|---|---|
| `AAECAw` | accept: bytes `00010203` |
| `AAECAw==` | reject: padding |
| `AAECAx` | reject: non-zero trailing bits |
| `AA+CAw` | reject: character outside the alphabet |
| `AAEC Aw` | reject: whitespace |
