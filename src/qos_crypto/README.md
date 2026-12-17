# `qos_crypto`

Cryptographic primitives used by `QuorumOS` crates.

Enable the `ml-dsa` feature for ML-DSA-87 signing and verification, or
`hpke` for hybrid encryption. Each module accepts raw public keys and
returns typed values. Public keys expose `sha256_fingerprint()` for
applications that identify keys by the SHA-256 digest of their raw bytes.

QOS roles, key IDs, signing domains and CBOR records live in `qos_key_set`.
