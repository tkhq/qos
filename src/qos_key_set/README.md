# `qos_key_set`

Post-quantum keys for QOS. This crate replaces the `qos_p256` keys with
ML-DSA-87 signing keys and one-time ML-KEM-1024+P-384 HPKE encryption targets. It
derives the Quorum Key, the per-boot ephemeral auth key and the Operator auth
key from 32-byte seeds. Every signature and ciphertext is bound to a context
label. [SPEC.md](./SPEC.md) has the key schemes and test vectors.

## Cryptography libraries

### ML-DSA-87: `aws-lc-rs`

- Its ML-DSA code is mldsa-native, whose C code has CBMC proofs. AWS-LC keeps
  it inside its FIPS module.
- Signing uses the long-lived secret keys (Quorum Key, Operator and ephemeral
  auth keys), where side channels matter most.
- `rustls` already brings in `aws-lc-rs`, so this adds no C dependency.

We did not choose the RustCrypto `ml-dsa` crate. Its first stable release,
0.1.0, came out in May 2026, and it has no public audit. It had a signing
timing side channel (RUSTSEC-2025-0144, fixed in 0.1.0-rc.3). It would not
remove the C toolchain while `rustls` uses `aws-lc-rs`. Revisit if `ml-dsa`
gets an audit and `rustls` moves to a pure-Rust provider.

### ML-KEM-1024+P-384 HPKE: `hpke` over `ml-kem` and `p384`

HPKE uses the `hpke` crate (rust-hpke) with one fixed suite: KEM
`hpke::kem::MlKem1024P384` (`0x0051`), KDF HKDF-SHA384 and AEAD
AES-256-GCM, in base mode only. The KEM runs on the RustCrypto `ml-kem` and
`p384` crates. All are pure Rust, so this crate has no KEM code of its own.
Decapsulation keys are 32-byte seeds, as draft-ietf-hpke-pq specifies. Long-lived
ciphertext, such as quorum key shares, gets category-5 post-quantum security,
and a break of either ML-KEM or P-384 alone does not expose it.

The `hpke` features are `aes`, `alloc`, `hkdfsha2`, `mlkem` and `nistp`.
`mlkem` also builds `x-wing`, which depends on `x25519-dalek` and
`curve25519-dalek`, and `nistp` also builds `p256` and `p521`. This crate
does not call them.

### Known limitation: hybrid KEM

- The hybrid does not protect against a bug in the combiner, the HPKE key
  schedule or the AEAD.
- The KEM follows unfinished IETF drafts, so its wire format can change.
  Every persisted key, key id and envelope carries the `alg` id.
- We have not confirmed an audit of `hpke`, `ml-kem` or `p384`.

### Deterministic CBOR: own codec

Keys, key ids, signatures, envelopes and targets are COSE structures and typed
maps in deterministic CBOR. The crate has its own small encoder and strict
decoder, and only the COSE structures it uses. The decoder accepts only input
that is already deterministic. It refuses floats, indefinite lengths, simple
values other than `false`, `true` and `null`, and nesting deeper than 16. It
never panics.

Seed derivation runs HKDF-SHA512 as two HMAC-SHA512 calls over `hmac`, so the
PRK and the output block are wiped on drop.

### Known limitation: randomness failure while signing

If the OS random generator fails while AWS-LC signs with ML-DSA-87, AWS-LC
aborts the process. Signing does not return an error.

### Known limitation: dependency intermediates

This crate wipes every secret it owns and turns on every dependency `zeroize`
feature on its path. The `ctr` and `cipher` features stay off: they wipe no
type this crate uses. No dependency is vendored or patched.

We accept that this dependency code drops secret intermediates without wiping
them:

| Crate | File | Holds |
|---|---|---|
| ml-kem 0.3.7 | `src/decapsulation_key.rs`, `src/pke.rs`, `src/algebra.rs` | key generation sigma, s, e, e_hat and PRF output |
| ml-kem 0.3.7 | `src/encapsulation_key.rs` | encapsulation randomness m, and (K, r) |
| ml-kem 0.3.7 | `src/decapsulation_key.rs` | decapsulation re-encryption mp, Kp, rp, Kbar |
| ml-kem 0.3.7 | `src/crypto.rs` | SHA3-512 output K‖r, PRF output |
| ml-kem 0.3.7 | `src/pke.rs` | decrypt and encrypt locals (module-lattice 0.2.6 types do not wipe on drop) |
| hkdf 0.13.0 | `src/lib.rs` | HPKE key schedule PRK, and expand blocks (AES key, base nonce, exporter secret) |
| hpke 0.15.2 | `src/kdf/two_stage_kdf.rs` | drops the hkdf PRK |
| hmac 0.13.0 | `src/block_api.rs`, `src/utils.rs` | key XOR ipad/opad, derived key, inner hash |
| sha2 0.11.3 | `src/sha512/` | SHA-512 message schedules |
| aes-gcm 0.11.1 | `src/lib.rs` | tag mask E_K(J0) |
