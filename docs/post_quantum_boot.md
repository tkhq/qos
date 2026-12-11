# Boot protocol for post-quantum QOS keys

This document specifies how boot, share posting and key forwarding use the [QOS key schemes](../src/qos_key_set/SPEC.md). It describes the protocol for the ML-KEM-1024+P-384 / ML-DSA-87 transports. Existing P-256 boots continue to use the v1 commitments.

## Manifest keys

A JSON key id uses the typed form `{"type": "mlDsa87KeyId", "id": "<base64url of the digest>"}`. The node type names the suite, one of `mlDsa87KeyId`, `mlKem1024P384KeyId` or `p256KeyId`. A parser rejects a bare string where a key id node belongs.

### Key table

The manifest envelope carries the keys that the manifest names by id. The key table is a JSON array of typed entries, in any whitespace and member order. Entries are sorted bytewise by the `id` text of their key id nodes, each key once. Each entry has exactly the members `type`, `id` (a typed key id node) and `key` (base64url).

| Entry `type` | `key` holds | Allowed for |
|---|---|---|
| `coseKey` | the `PublicKey` CBOR bytes | any key the manifest names by an `mlDsa87KeyId` |
| `p256LegacyKey` | the 130-byte `qos_p256` public key | only the manifest's quorum key id, and only when it is a `p256KeyId` |

```json
[
  {
    "type": "coseKey",
    "id": { "type": "mlDsa87KeyId", "id": "ZpCJiQy077mFikf9E3CspJ6-cpe70tj28CF9styi7O8" },
    "key": "<base64url of the PublicKey CBOR bytes>"
  },
  {
    "type": "p256LegacyKey",
    "id": { "type": "p256KeyId", "id": "<base64url of the digest>" },
    "key": "<base64url of the 130-byte P-256 public key>"
  }
]
```

#### Load the key table

```text
LOAD_KEY_TABLE(entries, ids, quorum_key_id) -> keys

Input:
  entries: JSON array from the manifest envelope
  ids: the KeyIds that the approved manifest holds
  quorum_key_id: the manifest's namespace.quorumKeyId (one of ids)

Output:
  keys: map from KeyId to PublicKey, or error

Process:
  1. Reject a duplicate JSON member name in the raw input
  2. Reject an entry with a member other than type, id and key, or a type other than "coseKey" and "p256LegacyKey"
  3. Reject unless the entries are sorted by the id text, bytewise, with no id twice
  4. For each entry:
     a. Reject a key id node with a member other than type and id, or an unknown node type.
        id = KeyId { suite of the node type, digest = base64url decode of the node's id (key specification, section 7) };
        reject unless the digest is 32 bytes
     b. bytes = base64url decode of key (key specification, section 7); reject on error
     c. If type is "coseKey":
          reject unless the node type is "mlDsa87KeyId"
          public_key = PARSE_PUBLIC_KEY(bytes, id)     // recomputes KEY_ID; rejects an id member that differs
     d. If type is "p256LegacyKey":
          reject unless id == quorum_key_id and the node type is "p256KeyId"
          reject unless bytes is 130 bytes and parses as a qos_p256 public key
          reject unless P256_KEY_ID(bytes) == id
     e. Reject unless id is in ids
  5. Reject unless every id in ids has an entry
  6. Return keys
```

The table is outside the manifest hash. An entry is trusted only because its key hashes to an id in the approved manifest. The `id` node makes ids readable in diffs and tools. It is checked, never trusted.

The JSON types for entries and key ids form a separate registry from the CBOR object types. The registry rules in section 7 of the key specification apply.

## Approvals and target binding

**Approvals** sign the 32-byte manifest hash: the SHA-256 of the manifest's QOS canonical JSON. A manifest-set approval uses `qos/manifest-approval/v1` and a share-set approval `qos/share-approval/v1`, so one is never accepted as the other.

The binding is the hash of the manifest that the receiver runs under. For a key forward, that is the new node's manifest hash.

The receiver supplies this hash as the 32-byte binding to `NEW_TARGET`. The sender obtains the expected hash from the approved manifest and supplies it to `VERIFY_TARGET`. Section 5 of the key specification defines both operations and the associated data used by the envelope.

## Open targets

```text
MAX_OPEN_TARGETS   = 32
TARGET_LIFETIME    = 3 hours  // how long the receiver holds an unused one-time key, by enclave time; not part of the signed target
```

- A receiver holds at most `MAX_OPEN_TARGETS` one-time keys.
- `NEW_TARGET` beyond that bound deletes the oldest open one-time key first.
- The receiver deletes an unused one-time key `TARGET_LIFETIME` after `NEW_TARGET` made it, by enclave time. OPEN to a deleted key fails.
- The signature covers neither a timestamp nor an expiry. Senders do not check the age of a target.
- The deletion is memory hygiene and defense in depth only. The host influences enclave time, so the count bound is the guarantee.
- A host can make the receiver churn targets and evict a sender's target. The sender can request a new target after eviction.

## PCR commitments

An enclave commits its ephemeral keys and its manifest hash with the manifest PCR commitment of `qos_nsm`:

- PCR16 commits the setup keys and PCR17 the live keys.
- A boot whose manifest sets both transports to P-256 uses the v1 domains, unchanged. Its attestation document's `public_key` is the P-256 ephemeral public key.
- Every other boot uses the v2 domains below. Its `public_key` is an `EphemeralKeyIds` record, a list of typed key ids.
- The preimage format is the same in both versions. Only the domain and the `public_key` bytes differ.

```text
SETUP_DOMAIN           = "qos-setup-manifest-pcr-commitment-v2"
LIVE_DOMAIN            = "qos-live-manifest-pcr-commitment-v2"
```

Section 5 of the key specification defines the 90-byte `EphemeralKeyIds` record.

```text
PCR_VALUE(domain, manifest_hash, key_ids) -> pcr

Input:
  domain: SETUP_DOMAIN or LIVE_DOMAIN
  manifest_hash: 32 bytes
  key_ids: CBOR bytes of an EphemeralKeyIds record

Process:
  1. Decode key_ids with the strict decoder and check the EphemeralKeyIds schema
  2. input = QOS canonical JSON of
       { "domain": domain, "ephemeralPublicKey": hex(key_ids), "manifestHash": hex(manifest_hash) }
       // the qos_nsm manifest commitment preimage, with lowercase hex
  3. commitment = SHA-384(input)
  4. Return SHA-384(48 zero bytes || commitment)      // one extension of the zero-initialized PCR
```

## Enclave targets

The sender performs these checks in order before encrypting to an enclave target.

1. Verify the attestation chain to the AWS Nitro root, PCR0 through PCR3 against the approved manifest, and every release-pinned PCR present.
2. Its `user_data` field equals the approved manifest hash.
3. Its `public_key` field parses as an `EphemeralKeyIds` record, and the received ephemeral auth key hashes to the ML-DSA-87 id in it.
4. PCR16 equals `PCR_VALUE(SETUP_DOMAIN, manifest_hash, public_key)`. This refuses a live-key attestation document, whose `public_key` holds the live keys.
5. `VERIFY_TARGET` succeeds with that auth key, the intended context and the approved manifest hash.

Key-forward and transport policy:

- For a key forward, the approved manifest is the new node's manifest.
- Before it encrypts, the exporter also runs its manifest checks on that manifest: approvals, quorum key id, manifest set, namespace, nonce and PCR3.
- A sender refuses a manifest whose transport for the operation is weaker than its own policy.
- `qos_client` has a minimum share-post transport.
- An exporter whose own key-forward transport is ML-KEM-1024+P-384 refuses a P-256 one.

The sender encrypts with the verified target. The envelope uses `TARGET_AAD(manifest_hash, auth_key_id)` as defined in the key specification.

## Test vectors

The [shared vectors](../src/qos_key_set/vectors.json) include `key_table` and `pcr_commitment` cases alongside the key records used to construct them.
