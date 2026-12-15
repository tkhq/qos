# `qos_key_set`

This crate provides ML-DSA-87 signatures and hybrid ML-KEM-1024+P-384 HPKE
for QOS. Each key type exposes the operations allowed for its role.

## Sign and verify

Load a role-specific seed with `from_file` or `from_file_contents`, then
pass it to the corresponding key type's `from_seed` constructor.

- `QuorumKeys` signs key-forward envelopes with `KEY_FORWARD_AUTH`.
- `OperatorKeys` signs approvals with `MANIFEST_APPROVAL` or `SHARE_APPROVAL`.
  Enable the `client` feature to sign as an operator.
- `EphemeralKeys` signs one-time encryption targets for the current boot.

Load the public key with `VerifyingKey::from_pinned(&id, &record)` using a
trusted `QuorumKeyId` or `OperatorKeyId`. Call `VerifyingKey::verify` with the
expected domain, message and signature. For legacy P-256 quorum keys, use
`legacy::quorum_key_p256`.

## Post a share or forward a key

1. The receiver calls `EphemeralKeys::new_target` with `SHARE_POST` or
   `KEY_FORWARD` and a binding such as the manifest hash. It keeps the
   `OneTimeDecryptionKey` and sends the `SignedTarget`.
2. The sender loads the receiver's public key with `VerifyingKey::from_pinned`
   using the key ID from a verified attestation. It calls `SignedTarget::verify`
   with that key and the domain and binding it expects.
3. The sender calls `VerifiedTarget::encrypt` to produce an `Envelope`.
4. For share posting, send the envelope. For key forwarding, also send a
   quorum signature over the encoded envelope. The receiver verifies it with
   the pinned quorum key and `KEY_FORWARD_AUTH` before decrypting.
5. The receiver calls `OneTimeDecryptionKey::decrypt`. Each attempt consumes
   the key, even if decryption fails.

## QOS object registry

Use `to_cbor` and `from_cbor` to exchange signatures, targets and envelopes.
All QOS key-set records share one [object registry](SPEC.md#7-encoding).
Each record carries a type ID whose meaning stays fixed across versions.
Parsers reject unknown or unexpected types.

See the [integration tests](tests/keys.rs) for examples and [SPEC.md](SPEC.md)
for wire formats and test vectors.
