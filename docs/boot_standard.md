## Goal

Boot a QOS node with an approved manifest and pivot binary, then provision it
with Quorum Key shares. Share Holders verify the node's attestation document
and post their shares encrypted to the node's Ephemeral Key. When the
threshold of shares is posted, the node rebuilds the Quorum Key and starts the
Pivot App.

## When Is Boot Standard Required?

In Boot Standard, Share Holders post Quorum Key shares to a fresh node after
they verify its setup attestation. In [Key Forward](key_forward.md), a
provisioned node in the same namespace (the source node) exports the Quorum Key
to a fresh node with no human involvement.

Every change to an enclave (new pivot app, QOS image or manifest
configuration) ships as a fresh node booted with a new approved manifest. The
fresh node needs Boot Standard only when no node can or may act as the source.
[`export_key`](../src/qos_core/src/protocol/services/key.rs) refuses to forward
the Quorum Key unless the new manifest passes its checks.

The deployer binds each enclave and its host services to one approved manifest
for the workload's lifetime. A different manifest needs a new enclave and new
host services.

Key Forward works for these changes, if a provisioned node in the namespace can
act as the source:

* Pivot App updates and pivot configuration changes (args, env, restart
  policy, socket pool size), through a new manifest with a higher nonce. This
  is the usual update.
* QOS image updates (new PCR0/PCR1/PCR2). The source node checks the new
  manifest's PCRs against the new node's attestation document, not its own
  measurements. The Manifest Set approvals vouch for the new QOS version.
* More capacity or replaced instances on the same manifest. An equal nonce is
  accepted when the manifest hash is the same.

These changes need Boot Standard, because the source node refuses to export or
no source node exists:

* The first boot of a namespace after genesis.
* Loss of every provisioned node in the namespace (disaster recovery).
* A change to the Manifest Set members or threshold (`DifferentManifestSet`).
  A source node trusts approvals only from its own Manifest Set.
* A change to PCR3, which is a new host IAM role or AWS account
  (`DifferentPcr3`).
* A change to the namespace name (`DifferentNamespaceName`).
* A change to `keyForwardTransport` (`KeyForwardTransportMismatch`). Both
  nodes need the same transport.
* A lower nonce than the source node's, or an equal nonce with a different
  manifest hash (`LowNonce`, `DifferentManifest`). A rollback can only be
  forwarded from a source node with a low enough nonce.
* A different Quorum Key (`DifferentQuorumKey`). In practice this is a new
  namespace with its own genesis ceremony.
* A QOS release that breaks the key forward protocol. If a source node on the
  old release cannot decode the new node's request or verify its attestation
  document, the first node on the new release boots standard. Treat any
  breaking change to `ProtocolMsg`, manifest encoding or attestation
  verification as a possible Boot Standard event, and test Key Forward across
  the version boundary.

## Manifest v3 workloads

The signed `workloads` node has type `namedWorkloads` and an `entries` map from
workload name to workload. In this release `entries` must contain exactly one
workload, of type `pivot`; the client names it `pivot`.
Names have 1 to 63 lowercase ASCII letters, digits or hyphens and must start
and end with a letter or digit.
Renaming a workload changes the manifest hash and requires fresh approvals.
The pivot specifies its binary hash, `args` and `restart` (`never` or
`always`). Omit `env` or supply an empty variable list. Boot rejects nonempty
environments.

The required Nitro `mode` controls output for the whole enclave. With
`debug`, QOS reprints workload output. With `attested`, it discards output.
Both modes require the same approval and attestation checks. Each of PCR0
through PCR3 must contain 96 lowercase hexadecimal characters. The client's
`--debug-mode` selects the mode independently of the Nitro launch flags.

Optional `bridgeConfig` and `dns` apply to the enclave. An absent or empty
bridge list means no bridges and is omitted on serialization. Server ports
must be unique and within the supported bridge range. Client bridges require
an enclave built with egress support. `dns` is a `staticResolvers` node
holding the v2 resolver list.

Every object except the `entries` map has a required `type`. QOS rejects
duplicate names, missing or unknown types and unknown fields. For a
rolling upgrade to a new workload type, first deploy a QOS release that
understands both types using a pivot manifest. That node can then forward
to a manifest with the new type and a higher nonce.

This canonical manifest uses illustrative identifiers, hashes and certificate
bytes. The key table and approvals belong to the envelope.

```json
{"bridgeConfig":[{"host":"0.0.0.0","port":"3000","type":"server"}],"dns":{"resolvers":["1.1.1.1"],"type":"staticResolvers"},"enclave":{"awsRootCertificate":"0404040404040404","mode":"attested","pcr0":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f","pcr1":"303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f","pcr2":"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f","pcr3":"909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","qosCommit":"3b3c8328","type":"nitro"},"keyForwardTransport":{"type":"hpkeMlKem1024EphMlDsa87"},"manifestSet":{"members":[{"alias":"alice","keyId":{"id":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","type":"mlDsa87KeyId"},"type":"operator"}],"threshold":"1","type":"thresholdSet"},"namespace":{"name":"pq","nonce":"1","quorumKeyId":{"id":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8","type":"mlDsa87KeyId"},"type":"namespace"},"sharePostTransport":{"type":"hpkeMlKem1024EphMlDsa87"},"shareSet":{"members":[{"alias":"bob","keyId":{"id":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","type":"mlDsa87KeyId"},"type":"operator"}],"threshold":"1","type":"thresholdSet"},"type":"manifest","version":"v3","workloads":{"entries":{"pivot":{"args":[],"hash":"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf","restart":"never","type":"pivot"}},"type":"namedWorkloads"}}
```

## Transports

A v3 manifest sets how secrets reach the Node in two fields. Each is a typed
JSON object such as `{"type":"hpkeP256EphP256"}`. An older manifest has
neither field and means `hpkeP256EphP256` for both.

* `sharePostTransport`: how a Share Holder posts a share (this document).
* `keyForwardTransport`: how a source node forwards the Quorum Key
  ([Key Forward](key_forward.md)).

| Value | Sender encrypts to | Ephemeral keys the boot commits to |
|---|---|---|
| `hpkeP256EphP256` | The P-256 setup Ephemeral Key, with the `qos_p256` envelope | The P-256 Ephemeral Key |
| `hpkeMlKem1024EphMlDsa87` | A one-time ML-KEM-1024+P-384 target signed by the ML-DSA-87 setup ephemeral auth key | The P-256 Ephemeral Key and the ML-DSA-87 ephemeral auth key |

Every boot makes a P-256 Ephemeral Key and writes it to the ephemeral key file
in the pre-v3 format, so a Pivot App can always read it. The two fields decide
what else the boot makes:

* Both `hpkeP256EphP256`: nothing else. The attestation document's
  `public_key` and the PCR16 and PCR17 commitments are the same as before v3.
* Either `hpkeMlKem1024EphMlDsa87`: an ML-DSA-87 ephemeral auth key too. Its
  seed is in the ephemeral key file's name with `-auth` before `.key`, such
  as `/qos.ephemeral-auth.key` beside `/qos.ephemeral.key`. `public_key`
  holds the 130-byte P-256 public key, followed by the CBOR
  `EphemeralKeyIds` record with the P-256 key ID first and the auth key ID second.

With an auth key, PCR16 and PCR17 hold the v2 commitment: the v1 JSON
preimage with the domain `qos-setup-manifest-pcr-commitment-v2` or
`qos-live-manifest-pcr-commitment-v2`, and the ephemeral key ids record, not
the P-256 public key, as `ephemeralPublicKey`. The record names the P-256
key, so the commitment binds both keys. Each response with an attestation document also carries the
auth key in `ephemeral_auth_key`, as base64url of its CBOR key record. Only
the JSON wire carries the new fields.

With `sharePostTransport` set to `hpkeMlKem1024EphMlDsa87`, steps 4 to 6
change:

* Each Share Holder sends a `ShareTargetRequest`. It gets back the setup
  attestation document, the auth key, and a one-time target for
  `qos/share-post/v1` signed by the auth key, as a base64url-encoded CBOR
  `SignedTarget` record.
* The Share Holder checks that the attested `public_key` names the auth key,
  that `user_data` is the manifest hash, and that the auth key signed the
  target for `qos/share-post/v1` and the manifest hash. It then seals its
  share to the target with `aad = manifest hash ‖ CBOR auth key id`.
* The Share Holder posts the share in a `SharePostAuthRequest`. The post
  carries the Share Holder's Share Set key and its signature over the manifest
  hash and the SHA-256 digests of the target and the envelope. An ML-DSA-87 key
  signs for `qos/share-approval/v1`. A P-256 key signs with `qos_p256`.
* The Node checks the key and the signature before it opens the target. It
  refuses an unsigned `SharePostRequest` (`ShareHolderUnauthenticated`) and a
  `ProvisionRequest` (`ShareTransportNotP256`).
* The Node records the signed record, key and signature in the envelope's
  `shareSetApprovals` as a `sharePost`.

Each Share Set member has at most one open target. A `ShareTargetRequest`
returns the same target until it is used. At most 32 targets are open at once,
and a new one evicts the oldest. A target expires 3 hours after the Node issues
it, and the Node drops its key at the next request. Each target opens one
share, and each member posts one share (`SharePosted`). A refused share post
puts the Node in `UnrecoverableError`, as a refused `ProvisionRequest` does.
Restart the Node to boot again. When the Node is provisioned or fails, it drops
all target keys.

With a v3 manifest and `sharePostTransport` set to `hpkeP256EphP256`, steps 4
to 6 run as written with a `ProvisionRequest`. The Node refuses a
`ShareTargetRequest` (`NoShareTargets`). The approval's P-256 key must be the
key id of the Share Set member with the same alias. The Node records the
approval in the v3 envelope as a `p256Approval`. The rebuilt seed must derive
`namespace.quorumKeyId` of either type.

A Share Holder can refuse a weaker transport than it expects.
`qos_client proxy-re-encrypt-share --min-share-post-transport
hpkeMlKem1024EphMlDsa87` refuses any manifest before v3 and any manifest whose
`sharePostTransport` is `hpkeP256EphP256`.

## New terms

* **Node**: The unprovisioned QOS node to boot.
* **Manifest Envelope**: The manifest that boots the Node, plus Manifest Set approvals.
* **Share Holder**: A Share Set member who holds an encrypted Quorum Key share and approves provisioning for a manifest.
* **Setup Ephemeral Key**: A temporary P-256 key the Node makes at boot. Share Holders encrypt their shares to it. Setup attestations commit this key and the manifest hash in PCR16.
* **Live Ephemeral Key**: A P-256 key made at boot and installed after provisioning. Live and app attestations commit this key and the manifest hash in PCR17.

## Other relevant terms

* **Nonce**: A counter that tracks the latest manifest of a Namespace. Each new manifest for a Namespace has a nonce at least 1 greater than the last one.
* **Pivot App**: The application the Node runs, also called the Enclave Application.
* **Manifest Set**: The members who can approve manifests for a Namespace.
* **Share Set**: The members who can provision Quorum Key shares to a Node.
* **Quorum Key**: The namespace key that the Node rebuilds from Share Set shares after attestation.

## Routine

In this example, a client makes every request and reaches the Node through
`qos_host`.

1) The Client prepares a Manifest Envelope.

    ```rust
    struct ManifestEnvelope {
      manifest: Manifest,
      manifest_set_approvals: Vec<Approval>,
      share_set_approvals: Vec<Approval>,
    }
    ```

    The manifest sets the namespace, nonce, Quorum Key public key, Pivot App
    hash, restart policy, optional pivot configuration, Manifest Set, Share Set
    and Nitro PCR values. The envelope needs at least
    `manifest.manifest_set.threshold` valid approvals from distinct Manifest
    Set members. `manifest.share_set.threshold` controls Quorum Key
    reconstruction, not manifest approval.

2) The Client sends the Node a `BootStandardRequest`.

    ```rust
    struct BootStandardRequest {
      manifest_envelope: ManifestEnvelope,
      pivot: Vec<u8>,
    }
    ```

3) The Node handles the request in
   [`put_manifest_and_pivot`](../src/qos_core/src/protocol/services/boot.rs) and
   [`boot_standard`](../src/qos_core/src/protocol/services/boot.rs):
    1) Check that at least `manifest.manifest_set.threshold` distinct Manifest Set members approved the manifest ([`ManifestEnvelope::check_approvals`](../src/qos_core/src/protocol/services/boot.rs)).
    1) Refuse an envelope that already holds Share Set approvals. The Node records those as shares arrive.
    1) Check the Pivot App binary against the signed hash in `workloads.entries.<name>.hash` for v3 or `pivot.hash` for v0–v2.
    1) Make the setup and live Ephemeral Keys.
    1) Extend PCR16 with the setup manifest/key commitment, PCR17 with the live manifest/key commitment and PCR18 with the ephemeral-free manifest commitment. Lock the full attestable PCR range before publishing pivot start files.
    1) Write the setup Ephemeral Key, Pivot App binary and Manifest Envelope to disk.
    1) Request a setup attestation with the manifest hash in `user_data` and the setup Ephemeral Key public key in `public_key`.
    1) Return the NSM response with the COSE Sign1 attestation document.

        ```rust
        struct BootStandardResponse {
          nsm_response: NsmResponse,
        }
        ```

4) Each Share Holder verifies the attestation document, as
   [`proxy_re_encrypt_share`](../src/qos_client/src/cli/services.rs) does:
    1) Check the document's basic validity (cert chain and so on). This shows that an AWS NSM made the document recently.
    1) Check that `user_data` is the manifest hash.
    1) Check that PCR0, PCR1, PCR2 and PCR3 in the manifest match the document. This shows the enclave runs the intended QOS version under the intended AWS identity.
    1) Check that the document has every PCR in the release-pinned attestable range.
    1) Recompute the setup manifest/key commitment from the manifest hash and the attested `public_key`, and check it against PCR16.
    1) Read the setup Ephemeral Key public key from `public_key`.
    1) Check that the envelope has at least `manifest.manifest_set.threshold` valid Manifest Set approvals.
    1) Check that the Share Holder is in the manifest's Share Set.
    1) Do the human checks, such as the namespace name, nonce, IAM role and Manifest Set approvers.

5) Each Share Holder decrypts their share and builds a `ProvisionRequest`.

    ```rust
    struct ProvisionRequest {
      share: Vec<u8>,
      approval: Approval,
    }
    ```

    `share` is the share re-encrypted to the setup Ephemeral Key. `approval`
    is the Share Holder's signature over the manifest hash, plus their member
    information. It proves the Share Holder chose to provision this manifest.

6) The Node handles each `ProvisionRequest` in
   [`provision`](../src/qos_core/src/protocol/services/provision.rs):
    1) Read the Manifest Envelope written at boot.
    1) Verify the approval signature over the manifest hash.
    1) Check that the approver is in the manifest's Share Set.
    1) Record the approval in the local Manifest Envelope for audit.
    1) Decrypt the share with the setup Ephemeral Key.
    1) Add the share to the provisioning state. Each recorded approval matches one posted share.
    1) Below `manifest.share_set.threshold` shares, return `ProvisionResponse { reconstructed: false }`.
    1) At `manifest.share_set.threshold` shares, rebuild the Quorum Key with Shamir reconstruction. The original Shamir split sets the real threshold, so `manifest.share_set.threshold` must be at least that.
    1) Check that the rebuilt Quorum Key public key matches `manifest.namespace.quorum_key`. This is the cryptographic check: shares that cannot rebuild the intended key fail provisioning.
    1) Rotate to the precommitted live Ephemeral Key, so the app never reuses the setup key.
    1) Write the Quorum Key to disk. The Node then pivots to the Pivot App.
    1) Return `ProvisionResponse { reconstructed: true }`.

        ```rust
        struct ProvisionResponse {
          reconstructed: bool,
        }
        ```

7) When the Manifest Envelope, Pivot App binary and Quorum Key all exist, the
   reaper starts the Pivot App with the args, env and other pivot configuration
   from the manifest.
