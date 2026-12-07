# Proposal: hybrid post-quantum encryption for the QOS key set

**Status:** proposal, with a working implementation in `src/hybrid.rs`.
**Scope:** `qos_p256`'s encryption path only. Signing and attestation are out of
scope.

## The problem

QOS encrypts with P-256 ECDH (`qos_p256::encrypt`, documented in `SPEC.md` as
"P256 HPKE", explicitly not RFC 9180). Each envelope carries the ephemeral
sender public key in the clear, so the ECDH shared secret is recoverable from
the envelope by anyone who can solve the discrete log — which is what Shor's
algorithm does.

Encryption and signing are not symmetrically exposed here, and the asymmetry is
the entire argument:

| | Forging a signature | Decrypting a recorded ciphertext |
| --- | --- | --- |
| When the attacker needs a quantum computer | at signing time | any time, forever |
| Can you fix it after the fact | yes — rotate the key | **no — the bytes are already captured** |

That makes this a "harvest now, decrypt later" problem, and it is why NIST and
the IETF sequenced hybrid key establishment ahead of post-quantum signatures.

## Why it matters more here than in most places

What QOS protects with this construction is not session data:

| Call site | Encrypted payload |
| --- | --- |
| `qos_core::protocol::services::genesis` (~line 197) | quorum key **shares** |
| `qos_core::protocol::services::genesis` (~line 210) | the **master seed**, to the disaster-recovery key |
| `qos_core::protocol::services::key` (~line 130) | the master seed, to an ephemeral key |

The master seed is the root of the whole key set — `SPEC.md` derives the P-256
signing key, the P-256 HPKE key and the AES-GCM key from it. An adversary who
records one genesis or key-provisioning envelope today and decrypts it in some
later year recovers that root. Key rotation afterwards does not undo it.

These envelopes are also exactly the kind an adversary can plausibly obtain:
they are written during ceremonies, handed to operators, stored for disaster
recovery, and backed up. They are long-lived by design.

## The construction

`src/hybrid.rs` adds ML-KEM-768 encapsulation alongside the existing ECDH,
without changing the classical half:

```text
ecdh_ss     = ECDH(ephemeral_p256_sk, receiver_p256_pk)
(ct, pq_ss) = ML-KEM-768.Encapsulate(receiver_ml_kem_ek)
pre_image   = sender_p256_pk || receiver_p256_pk || ecdh_ss || pq_ss
key         = HMAC-SHA512(key = pre_image, msg = "qos_hybrid_ml_kem_768_p256_hmac_message")[..32]
AAD         = sender_p256_pk || len || receiver_p256_pk || len || ct || len
ciphertext  = AES-256-GCM(key, nonce, message, AAD)
```

Three deliberate properties:

1. **Both shared secrets sit in the HMAC key position**, so the result is as
   strong as the *stronger* of the two primitives. Breaking P-256 alone leaves
   an attacker unable to derive the key without `pq_ss`; breaking ML-KEM alone
   leaves them needing `ecdh_ss`. This is the standard hybrid combiner argument,
   and it is why adding ML-KEM cannot make things worse even if the ML-KEM
   implementation turns out to be flawed.
2. **The ML-KEM ciphertext is bound into the AAD.** ML-KEM is IND-CCA2 and
   returns a *different* shared secret rather than an error for a malformed
   ciphertext, so the AEAD has to be what rejects tampering. Tested by
   `substituted_ml_kem_ciphertext_is_rejected` and
   `mutated_ml_kem_ciphertext_is_rejected`.
3. **The classical half is untouched** — same ECDH, same HMAC-SHA512-as-PRF
   shape, same AES-256-GCM, with a distinct domain-separation tag so a key
   derived for one construction can never collide with the other.

## The cost

Measured by `size_overhead_is_what_we_claim`:

| Payload | Legacy | Hybrid | Delta |
| --- | --- | --- | --- |
| 32-byte master seed | 129 bytes | 1,221 bytes | +1,092 |

The delta is the 1,088-byte ML-KEM-768 ciphertext plus borsh's 4-byte length
prefix, and it is constant regardless of payload size. The receiver's public key
also grows by 1,184 bytes (the ML-KEM-768 encapsulation key).

For envelopes that guard quorum shares and master seeds — of which there are a
handful per ceremony, not a stream — 1 kB is not a meaningful cost.

## The wire-format obstacle, which is the real blocker

`qos_p256::encrypt::Envelope` is:

```rust
pub struct Envelope {
    nonce: [u8; 12],
    pub ephemeral_sender_public: [u8; 65],
    encrypted_message: Vec<u8>,
}
```

borsh-serialized, with `try_from_slice` rejecting trailing bytes. **There is no
version, suite or algorithm field anywhere in it.** So there is no in-band way
to say "this envelope uses a different KEM", and no negotiation point.

This is worth separating from the post-quantum question, because it is a gap on
its own: *any* future change to the encryption suite — a different AEAD, a
different KDF, a larger curve — faces the same wall. Adding agility is cheap
today and gets more expensive with every envelope written in the current format.

This proposal works around it rather than solving it. `HybridEnvelope` is a
separate borsh type, and `looks_like_legacy_envelope` routes by structure using
two invariants a legacy envelope always satisfies: the SEC1 tag at offset 12 is
always `0x04` (`PublicKey::from_sec1_bytes` rejects a 65-byte input otherwise),
and the total length always equals `81 + declared_message_len`.

That routing is a hint, not a security boundary. The intended decrypt-anything
order is legacy first, hybrid on failure — so a legacy envelope is never fed to
the hybrid path, and a hybrid envelope that coincidentally satisfied the legacy
invariants would fail AES-GCM authentication and fall through correctly. Tested
by `legacy_detection_discriminates` and `constructions_do_not_cross_decrypt`.

**A version field would be better than this.** If maintainers would rather add
one, the detection helper can be deleted and `HybridEnvelope` folded into a
borsh enum. That is a cleaner end state and this patch is not an argument
against it.

## The dependency question, stated plainly

This uses `ml-kem` 0.3.4 (RustCrypto), because QOS already depends on `p256`,
`sha2`, `hkdf`, `hmac` and `aes-gcm` from the same ecosystem and generation, so
it adds no new dependency family.

Its README says: **"The implementation contained in this crate has never been
independently audited!"**

For code guarding a master seed inside an enclave, that is a legitimate
objection, and it should be weighed rather than waved through:

- `libcrux-ml-kem` (Cryspen) is **formally verified** via F*/HACL*, which is a
  stronger assurance story than an audit and is the main alternative.
- `pqcrypto-mlkem` wraps PQClean C, which trades Rust memory-safety and
  reproducible enclave builds for a more battle-tested core.

The construction in `src/hybrid.rs` does not depend on which crate provides
ML-KEM-768; swapping it is a contained change. **Choosing is a maintainer
decision, and the hybrid combiner is specifically designed so that a flaw in the
ML-KEM implementation cannot weaken the existing P-256 guarantee.**

## Migrating the call sites is blocked by two *external* formats

I set out to wire the hybrid path into `genesis.rs` and `key.rs` behind a flag,
and stopped once it became clear that neither is a flag flip. Both HNDL-exposed
call sites are constrained by formats QOS does not own, and that — not the
cryptography — is the real cost of migration.

### `genesis.rs`: the operator key format

`personal_pub.encrypt(&share[..])` encrypts to `share_set_member.pub_key`, a
65-byte P-256 point supplied by each operator. A hybrid recipient needs an
ML-KEM encapsulation key as well, so migrating this path means changing what a
share-set member *is*: the `pub_key` wire format, client-side key generation,
the ceremony in which operators produce keys, and backward compatibility for
every member key already issued. That is a protocol and operational change, not
a code change.

### `key.rs`: the Nitro attestation document's 1024-byte limit

This one is a hard stop. The ephemeral key comes from
`attestation_doc.public_key`, and that field is capped:

```rust
// qos_nsm/src/nitro/syntactic_validation.rs
const MAX_PUB_KEY_LEN: usize = 1024;
```

Measured against it (see the `param_sizes` test):

| Parameter set | Encapsulation key | Ciphertext | Fits the 1024-byte field |
| --- | --- | --- | --- |
| ML-KEM-512 | 800 B | 768 B | **yes** |
| ML-KEM-768 | 1,184 B | 1,088 B | no |
| ML-KEM-1024 | 1,568 B | 1,568 B | no |

**ML-KEM-768 cannot be carried in the attestation document's `public_key`
field.** The binding to the attestation is the whole point of that path — it is
what proves the ephemeral key belongs to a genuine enclave — so moving the key
elsewhere is not free.

Three options, none obviously right:

1. **Use ML-KEM-512 for this path.** It fits at 800 B and is a standard FIPS 203
   parameter set, but it is NIST category 1 (~AES-128) rather than category 3,
   and it means two parameter sets in one system.
2. **Carry the ML-KEM key in `user_data` instead**, keeping P-256 in
   `public_key`. `user_data` is also attested, so the binding survives — but
   this changes the attestation request shape and whatever else reads that
   field.
3. **Put a hash of the ML-KEM key in the attestation and the key beside it.**
   Preserves the binding with 32 bytes, at the cost of an extra transport field.

I have deliberately not chosen. Each trades differently against ceremony
disruption and assurance level, and those are maintainer calls.

### What this means for sequencing

The cryptography is the easy part and it is done. The expensive parts are a
1024-byte attestation field and an operator key format. Both arguments for
acting sooner rather than later are about those, not about ML-KEM: changing
operator key formats gets harder with every key issued, and every envelope
written today in the current format is one an adversary may already have.

## What this patch does not do

- **It does not change any call site.** `genesis.rs` and `key.rs` still use the
  classical path; nothing is migrated. Switching them is a protocol decision
  with ceremony and backward-compatibility consequences, and it belongs in a
  separate change.
- **It does not add a version field** to the existing envelope — see above.
- **It does not touch signing or attestation.** Signatures have a genuinely
  different threat model and are not urgent in the same way.
- **It is not audited**, and neither is its ML-KEM dependency.
- **It does not address the quorum-share threshold scheme**, only the envelopes
  those shares travel in.

## Tests

`cargo test -p qos_p256` — 54 unit tests pass (42 before this change, 12 added),
plus 7 integration tests.

The 12 added tests cover: round-trip; envelope uniqueness across encryptions;
wrong-recipient rejection; tampered-ciphertext rejection; substituted and
mutated ML-KEM ciphertext rejection; wrong-length ML-KEM ciphertext rejection;
the FIPS 203 ciphertext length; legacy-vs-hybrid discrimination across payload
sizes; junk rejection; cross-construction decryption failure; and the size
overhead claimed above.
