# Verify an Attestation Document Against a Manifest

This procedure verifies that a QOS attestation document is authentic and binds
the expected manifest, enclave measurements, and ephemeral public key. It needs
the COSE_Sign1 document, the manifest (or its envelope), and a trusted copy of
the AWS Nitro Enclaves Root-G1 certificate.

Choose the expected attestation kind before starting: **setup** for a boot or
provisioning document, or **live** for a post-provision app document.

This guide assumes the [v3 hybrid transport settings](boot_standard.md#manifest-v3-workloads).

## Checklist

1. **Decode COSE_Sign1.** Accept an untagged four-item COSE_Sign1 array or CBOR
   tag 18. Require protected algorithm `-35` (ES384), and preserve the received
   `protected` and `payload` byte strings without re-encoding them.

2. **Decode the payload.** Require an AWS attestation map with non-empty
   `module_id`, `certificate`, and `cabundle`; `digest == SHA384`; a non-zero
   `timestamp`; and valid `pcrs`, `user_data`, and `public_key` byte strings.

3. **Verify the certificate path.** Ignore `cabundle[0]`, which is the
   document-supplied root. Validate pinned Root-G1 -> `cabundle[1..]` ->
   `certificate`, including signatures and validity windows, at the verifier's
   chosen validation time.

4. **Verify the COSE signature.** Use the P-384 public key from `certificate` to
   verify the raw 96-byte ECDSA signature over the SHA-384 digest of the encoded
   COSE `Sig_structure` defined below.

5. **Recompute the manifest hash.** Hash the manifest only, never its envelope:
   SHA-256 over [QOS canonical JSON](../src/qos_json/SPEC.md).
   Verify `user_data == manifest_hash` as raw bytes.

6. **Verify measured PCRs.** Require PCR0, PCR1, PCR2, and PCR3 to equal
   `manifest.enclave.pcr0..pcr3` byte-for-byte. Require every PCR index 0 through
   31 to be present.

7. **Validate the ephemeral keys.** At setup, `public_key` contains only
   the CBOR-encoded `EphemeralKeyId` record.
   A live document prefixes that record with the 130-byte P-256 public key
   (uncompressed encryption point followed by signing point). Require the
   ID to match the supplied ML-DSA-87 auth key.

8. **Verify key commitments.** At setup require PCR16 to be zero and check
   the manifest hash and encoded ID record against PCR19. For live keys,
   check the P-256 prefix against PCR17 and the ID record against PCR20,
   each with the same manifest hash.

9. **Verify the manifest-only commitment.** Reconstruct PCR18 from
   `manifest_hash` as below; this does not replace step 8's key binding.

## Constants

| Item | Value |
|---|---|
| COSE signature | ES384 (`alg = -35`), ECDSA P-384/SHA-384, raw `r || s` |
| Certificate signatures | ECDSA P-384/SHA-384 |
| Manifest hash | SHA-256, 32 bytes |
| PCR digest and length | SHA-384, 48 bytes |
| Attestable PCR indexes | 0 through 31 |
| Setup commitment | PCR16, domain `qos-setup-manifest-pcr-commitment-v1` |
| Live commitment | PCR17, domain `qos-live-manifest-pcr-commitment-v1` |
| Manifest-only commitment | PCR18, domain `qos-manifest-pcr-commitment-v1` |
| Setup auth ID | PCR19, domain `qos-setup-auth-key-pcr-commitment-v1` |
| Live auth ID | PCR20, domain `qos-live-auth-key-pcr-commitment-v1` |
| Commitment PCR initial value | 48 zero bytes |
| Commitment hex | Lowercase, no `0x` prefix |
| `ephemeralPublicKey` | Lowercase hex of the P-256 key (PCR16, PCR17) |
| `ephemeralKeyId` | Lowercase hex of the ID record (PCR19, PCR20) |
| Root-G1 SHA-256 fingerprint | `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b` (DER certificate) |

Download Root-G1 from
<https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip> or use
the [vendored certificate](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/static/aws_root_cert.pem).

## Constructions

### COSE `Sig_structure`

Encode this CBOR array with definite lengths, using the original byte strings:

```text
[
  "Signature1",
  protected,
  h'',
  payload
]
```

Compute `SHA384(encoded_array)` and verify the COSE signature as raw
`r || s`, where each scalar is a 48-byte big-endian integer. Convert to ASN.1
DER only when required by the cryptographic API.

### Manifest commitment PCR

Encode this UTF-8 canonical JSON with exactly the shown fields and no
whitespace:

```json
{"domain":"<domain>","ephemeralPublicKey":"<lowercase hex>","manifestHash":"<lowercase hex>"}
```

Auth ID commitments (PCR19, PCR20) name the field `ephemeralKeyId`.

Then compute:

```text
commitment  = SHA384(preimage)
expectedPcr = SHA384((0x00 * 48) || commitment)
```

Compare each `expectedPcr` with its register from step 8. See the
[commitment test vectors](../src/qos_nsm/tests/auth_commitment.rs).

### Manifest-only commitment PCR

PCR18 applies the same two hashes to this canonical JSON:

```json
{"domain":"qos-manifest-pcr-commitment-v1","manifestHash":"<lowercase hex>"}
```

## Pitfalls

- Pin Root-G1 out of band; never trust `cabundle[0]` as a trust anchor.
- Choose certificate validation time explicitly; archived documents may require
  the document timestamp because Nitro leaf certificates are short-lived.
- Hash the schema-specific canonical manifest, not received JSON bytes or the
  manifest envelope.
- Do not confuse the 32-byte SHA-256 manifest hash with 48-byte SHA-384 PCRs.
- Hash the P-256 prefix and CBOR record separately, each in its own preimage.
- Preserve the two commitment hash layers:
  `SHA384(zeros48 || SHA384(preimage))`.
- Keep setup (PCR16 and PCR19) separate from live (PCR17 and PCR20).
- Treat COSE signatures as raw `r || s`; many APIs expect DER instead.

## Reference

- Full verification flow:
  [`attestation_doc_from_der`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L457-L476) and
  [`verify_attestation_doc_against_manifest`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L236-L256)
- Certificate path and COSE signature:
  [`verify_certificate_chain`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L479-L505) and
  [`verify_cose_sign1_sig`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L509-L554)
- Manifest, PCR, nonce, and key bindings:
  [`verify_attestation_doc_against_user_input`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L323-L404)
  and
  [`verify_attestation_doc_manifest_commitment`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/nitro/mod.rs#L193-L229)
- Manifest hashing:
  [`VersionedManifest::manifest_hash`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_core/src/protocol/services/boot/manifest.rs#L121-L127)
  and [QOS canonical JSON](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_json/SPEC.md)
- End-to-end fixtures:
  [`MOCK_NSM_ATTESTATION_DOCUMENT`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/mock.rs#L55-L56)
  and [`MockNsm`](https://github.com/tkhq/qos/blob/1cf9b652a4616fc081948328e2b9ad57675c1395/src/qos_nsm/src/mock.rs#L109-L111)

Manifest approval verification and proof retrieval are outside this procedure.
