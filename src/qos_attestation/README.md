# qos_attestation

Attestation for QuorumOS, with optional caching for serving boot
proofs without an NSM request per response.

See the API documentation in [inputs.rs](src/inputs.rs),
[verify.rs](src/verify.rs), [verifier](src/verifier/mod.rs), and [cache.rs](src/cache.rs) for usage and contracts.

## Verification

Use `NsmProviderExt::attest_and_verify` for a local self-check, or
`VerifiedAttestationDocument::verify_at` to verify supplied bytes against a
trusted root and expected boot inputs. Supply a verification time in Unix
milliseconds to `verify_at`. It checks certificate validity at that time
and at issuance, accepting issuance anywhere within the supplied second.
`attest_and_verify` uses the NSM clock. The cache stops serving documents
when the certificate validity window closes.

Both `verify_at` and the app verifier require the QOS live attestation format.
All 32 registers must be present.

| Registers | Required values |
| --- | --- |
| PCR0–2 | Each measurement must match the manifest and contain 48 bytes with at least one nonzero byte. |
| PCR3 | The 48-byte measurement must match the manifest. |
| PCR4 | The host instance measurement is unrestricted. |
| PCR5–15, PCR19–31 | Each contains 48 zero bytes. QOS images are unsigned, so this includes PCR8. |
| PCR16 | The setup key is unavailable in a live proof, so its commitment is unchecked. |
| PCR17 | Commitment to the manifest hash and the document's live key. |
| PCR18 | Commitment to the manifest hash. |

## Verifying an app

Obtain pins independently of the proof. Implement [`TrustedApp`](src/verifier/policy.rs)
for one chain. `app.verifier()` snapshots the pins. Proofs are immutable and reusable.

| Chain | Documents in order | What verification establishes |
| --- | --- | --- |
| `DirectQuorumKey` | Payload | A pinned quorum key signed the message. |
| `ExactManifest` | Attestation, manifest | The boot matches a pinned manifest hash and its committed live key. |
| `EndorsedBoot` | Attestation, manifest, quorum key endorsement | The pinned key named by the manifest endorsed the boot, live key and provisioning. |

The two enclave chains return `VerifiedEnclave<App>`. Add a payload last
to obtain `SignedByEnclaveKey<App, T>`, which proves that enclave's live
key signed the message for `T`. With rotating pins, inspect the matching
key or manifest hash on the result. The application checks the message's
meaning, freshness and binding to the request.

### Direct quorum signature

This notary signs a receipt as canonical QOS JSON. `verify()` takes no
time argument because the signature does not establish when it was made.

```rust
use qos_attestation::verifier::{
    DirectQuorumKey, HasQuorumKey, PayloadWithSignature, PublicKey,
    Signature, SignedByQuorumKey, TrustPolicy, TrustedApp, VerificationError,
};

struct Notary(PublicKey);

impl HasQuorumKey for Notary {
    fn quorum_key(&self) -> &PublicKey { &self.0 }
}

impl TrustedApp<DirectQuorumKey> for Notary {
    fn trust_policy(&self) -> TrustPolicy<Self, DirectQuorumKey> {
        TrustPolicy::builder(self).quorum_key().build()
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Receipt {
    document_hash: String,
}

fn verify_receipt(
    trusted_key: PublicKey,
    receipt_json: &[u8],
    signature: Signature,
) -> Result<SignedByQuorumKey<Notary, Receipt>, VerificationError> {
    let notary: Notary = Notary(trusted_key);
    let payload: PayloadWithSignature<Receipt> =
        PayloadWithSignature::from_qos_json_bytes(receipt_json, signature)?;
    notary.verifier().with_payload(&payload).verify()
}
```

### A price oracle

Pin the hash of the manifest you trust. The oracle signs a quote with
the enclave's live key. Canonical QOS JSON encodes integers as decimal
strings, so the example uses `qos_json::string_or_numeric`.

```rust
use std::time::SystemTime;
use serde::{Deserialize, Serialize};
use qos_attestation::verifier::{
    Attestation, ExactManifest, HasManifestHash, Manifest, ManifestHash,
    PayloadWithSignature, Signature, SignedByEnclaveKey, TrustPolicy,
    TrustedApp, VerificationError,
};

struct Oracle(ManifestHash);

impl HasManifestHash for Oracle {
    fn manifest_hash(&self) -> &ManifestHash { &self.0 }
}

impl TrustedApp<ExactManifest> for Oracle {
    fn trust_policy(&self) -> TrustPolicy<Self, ExactManifest> {
        TrustPolicy::builder(self).exact_manifest().build()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Quote {
    pair: String,
    #[serde(with = "qos_json::string_or_numeric")]
    price_cents: u64,
}

fn verify_quote(
    trusted_hash_hex: &str,
    document: &[u8],
    manifest_bytes: &[u8],
    quote_json: &[u8],
    signature_hex: &str,
    at: SystemTime,
) -> Result<SignedByEnclaveKey<Oracle, Quote>, VerificationError> {
    let pin: ManifestHash = ManifestHash::from_hex(trusted_hash_hex)?;
    let oracle: Oracle = Oracle(pin);
    let attestation: Attestation = Attestation::from_nitro_document(document)?;
    let manifest: Manifest = Manifest::from_bytes(manifest_bytes)?;
    let signature: Signature = Signature::from_p256_hex(signature_hex)?;
    let payload: PayloadWithSignature<Quote> =
        PayloadWithSignature::from_qos_json_bytes(quote_json, signature)?;
    oracle.verifier()
        .with_attestation(&attestation)
        .with_manifest(&manifest)
        .with_payload(&payload)
        .verify(at)
}
```

### Trust rules

- `ExactManifest` requires code that commits PCR16–18 and locks all 32
  registers prior to app startup, releasing the live key only on provisioning.
  Check these properties of the image identified by PCR0–2 when pinning it.
- For `EndorsedBoot`, the quorum key must endorse only its own genuine boots.
  Supply its P-256 ECDSA signature over the nonempty `ENDORSEMENT_MESSAGE_PREFIX`
  followed by the original COSE bytes.
- Both chains use the bundled AWS root, reject a nonce, match `user_data` to
  the manifest hash and enforce the [register checks](#verification).
  Only test policies should use `test-support` to substitute a synthetic root.
- `verify(at)` checks the certificates at signed issuance. The boot timestamp
  in milliseconds must be at or before `at`. There is no maximum age.
  `VerificationError::InvalidAttestation(reason)` identifies the failed check.
- `provisioned_quorum_key()` returns the named key only when an endorsement
  or live-key signature proves provisioning. A boot does not date a payload.

### Choosing the payload

Use `from_qos_json_value` or `from_qos_json_bytes` for canonical QOS JSON.
Use `from_value_with_signed_qos_hash` for a signed SHA-256 digest of Borsh
bytes. Agree on the schema and purpose ahead of time. QOS JSON field names
identify the message domain and Borsh carries no type names. Use plain,
deterministic data types. The verifier decodes the authenticated encoding,
so fields skipped during serialization cannot carry unsigned values through.

`from_exact_bytes` returns `ExactBytes` for a signature over the original
bytes. `from_sha256_input` returns `Sha256Input` for a signature over their
SHA-256 digest. Include the full preimage, including any domain prefix, and
decode only after verification. Both byte types offer `as_bytes()` and
`into_vec()`.

## Optional cache

Enable the `cache` feature. With your NSM provider, manifest envelope, and live
key loaded at boot, start the cache in a Tokio runtime:

```rust
use std::sync::Arc;
use qos_attestation::{AttestationInputs, cache::{attest, AttestationCache}};

fn example() {
    let inputs = AttestationInputs::new(live_key.public_key(), &envelope);
    let nsm = Arc::new(nsm);
    let initial = attest(nsm.clone(), inputs).await?;
    let cache = AttestationCache::new(nsm, initial);
    let reader = cache.reader();
    let refresh_task = cache.start();
}
```

Keep `reader` in application state. In a request handler:

```rust, norun
let document = reader.latest().ok_or("attestation unavailable")?;
let cose_bytes: &[u8] = document.document();
// Include these bytes with the retained manifest in the boot-proof response.
```

Supervise `refresh_task`. Treat initial attestation failure or task termination
as fatal, and abort the task on shutdown. The application must handle periods
when no unexpired document is available. See [cache.rs](src/cache.rs) for the
failure and panic contracts.

The cache verifies every document against the provider root and fixed boot
inputs. Clients must verify boot proofs. Use the NSM directly when a request
needs a fresh or nonce-bound attestation. QEMU's placeholder certificates
cannot be used with this cache.

Boot-proof manifests are public, including pivot arguments and environment
variables. Keep secrets out of them.
