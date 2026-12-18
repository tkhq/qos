## Goal

Boot a QOS node with an approved v3 manifest and pivot binary. Each Share Holder
verifies the node's attestation and encrypts a share to a signed one-time target.
Once enough shares arrive, the node reconstructs the Quorum Key and starts the Pivot App.

## When Is Boot Standard Required?

Boot Standard is the provisioning mode where Share Holders post Quorum Key
shares to a freshly booted node after verifying its setup attestation. The
alternative, [Key Forward](key_forward.md), lets an already provisioned node in
the same namespace (the source node) export the Quorum Key to a fresh node with
no human involvement.

Every change deployed to an enclave — new pivot app, new QOS image, new
manifest configuration — is shipped by booting a fresh node with a new
Manifest-Set-approved manifest. The only question is whether that fresh node
can be provisioned by Key Forward or needs a Boot Standard share ceremony. The
answer depends on the source node:
[`export_key`](../src/qos_core/src/protocol/services/key.rs) refuses to
forward the Quorum Key unless the new manifest passes its checks. Boot Standard
is required exactly when no node can (or may) act as the source.

The deployer must ensure that each enclave and all associated host services are
bound to a single approved manifest. This binding must remain unchanged for the
workload's lifetime. A different approved manifest requires a new enclave and
new host services.

Changes that do **not** require Boot Standard — Key Forward works, as long as
at least one provisioned node in the namespace is able to act as the source:

* Pivot App updates (new pivot hash) and pivot configuration changes (args,
  env, restart policy, socket pool size), via a new approved manifest with an
  incremented nonce. This is the common update flow.
* QOS image updates (new PCR0/PCR1/PCR2). The source node checks the new manifest's
  PCRs against the *new node's* attestation document, not against its own
  measurements; the Manifest Set's threshold approvals are what vouch for the
  new QOS version.
* Adding capacity or replacing instances with an unchanged manifest (equal
  nonce is accepted when the manifest hash is identical).

Changes that **do** require Boot Standard — the source node refuses to export,
or no source node exists:

* First boot of a namespace after genesis: no provisioned node exists yet.
* Loss of every provisioned node in the namespace (disaster recovery).
* Manifest Set changes, members or threshold (`DifferentManifestSet`): a source
  node only trusts approvals from its own Manifest Set, so rotating the set
  requires re-provisioning by the Share Set.
* PCR3 changes, i.e. a new host IAM role or AWS account (`DifferentPcr3`).
* Changes to `keyForwardTransport` (`KeyForwardTransportMismatch`).
* Namespace name changes (`DifferentNamespaceName`).
* A manifest nonce lower than the source node's, or an equal nonce with a
  different manifest hash (`LowNonce`, `DifferentManifest`). A rollback can only
  be key-forwarded from a source node whose own nonce is low enough.
* A different Quorum Key (`DifferentQuorumKey`) — in practice a new namespace,
  starting with its own genesis ceremony.
* QOS releases that break the key-forward protocol itself: if a source node on
  the old release cannot decode the new node's request or verify its attestation
  document, the first node on the new release must be Boot Standard
  provisioned. Wire compatibility is normally maintained to avoid this, so
  treat any breaking change to `ProtocolMsg`, manifest encoding, or attestation
  verification as a potential Boot Standard event and verify Key Forward
  across the version boundary.

## Manifest v3 workloads

`workloads.entries` holds exactly one named pivot. Renaming it changes the
manifest hash and requires new approvals. This example uses hybrid encryption
for both share posting and key forwarding.

```json
{"bridgeConfig":[{"host":"0.0.0.0","port":"3000","type":"server"}],"dns":{"resolvers":["1.1.1.1"],"type":"staticResolvers"},"enclave":{"awsRootCertificate":"0404040404040404","mode":"attested","pcr0":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f","pcr1":"303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f","pcr2":"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f","pcr3":"909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","qosCommit":"3b3c8328","type":"nitro"},"keyForwardTransport":{"type":"hpkeMlKem1024EphMlDsa87"},"manifestSet":{"members":[{"alias":"alice","keyId":{"id":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","type":"mlDsa87KeyId"},"type":"operator"}],"threshold":"1","type":"thresholdSet"},"namespace":{"name":"pq","nonce":"1","quorumKeyId":{"id":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8","type":"mlDsa87KeyId"},"type":"namespace"},"sharePostTransport":{"type":"hpkeMlKem1024EphMlDsa87"},"shareSet":{"members":[{"alias":"bob","keyId":{"id":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","type":"mlDsa87KeyId"},"type":"operator"}],"threshold":"1","type":"thresholdSet"},"type":"manifest","version":"v3","workloads":{"entries":{"pivot":{"args":[],"hash":"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf","restart":"never","type":"pivot"}},"type":"namedWorkloads"}}
```

## New terms

* **Node**: The un-provisioned QOS node being booted.
* **Manifest Envelope**: The manifest used to boot the Node, plus approvals from the Manifest Set.
* **Share Holder**: A member of the Share Set who holds an encrypted quorum key share and can approve provisioning for a specific manifest.
* **Setup Ephemeral Key**: The setup ML-DSA-87 auth key signs one-time share targets. PCR19 binds the setup auth key ID to the manifest hash.
* **Live Ephemeral Key**: The Node switches to its live keys after provisioning. PCR17 binds the P-256 key and PCR20 binds the auth key ID to the manifest hash.

## Other relevant terms

* **Nonce**: A strictly monotonically increasing counter used to track the latest manifest of a Namespace. Concretely, anytime a new manifest is created for a Namespace, we expect it to have a Nonce at least 1 greater than the previous most recent manifest.
* **Pivot App**: The application a Node is intended to run. The application is also commonly referred to as an Enclave Application.
* **Manifest Set**: The set of members authorized to approve manifests for a Namespace.
* **Share Set**: The set of members authorized to provision quorum key shares to a Node.
* **Quorum Key**: The namespace key reconstructed from Share Set shares after the booted Node has been attested.

## Routine

The details for how clients and QOS nodes communicate can vary, but for the
sake of this example we assume that all requests are made from a client and the
Node is reachable through `qos_host`.

1) Before contacting the Node, the Client prepares a Manifest Envelope.

    The envelope carries a key table and approvals. The manifest pins the
    key IDs and specifies the namespace, nonce, expected Quorum Key ID,
    Pivot App hash, restart policy, optional pivot configuration, Manifest Set,
    Share Set, and Nitro PCR values. The Manifest Envelope must have
    at least `manifest.manifestSet.threshold` valid approvals from distinct
    members of the Manifest Set. The Share Set has its own threshold,
    `manifest.shareSet.threshold`, which controls quorum key reconstruction
    during provisioning rather than manifest approval.

2) The Node gets a `BootStandardRequest` from the Client.

    ```rust
    struct BootStandardRequest {
      manifest_envelope: ManifestEnvelopeV3,
      pivot: Vec<u8>,
    }
    ```

3) The Node processes the request in [the boot service](../src/qos_core/src/protocol/services/boot.rs).
    1) Check the key table against the signed key IDs and verify the Manifest Set approvals.
    1) Reject the request if the Manifest Envelope already contains Share Set approvals. Share Set approvals are recorded as shares are posted during provisioning, not during the initial boot instruction.
    1) Hash the submitted Pivot App binary and check that it matches `workloads.entries.<name>.hash`.
    1) Generate the setup Ephemeral Key and live Ephemeral Key.
    1) Leave PCR16 at zero. Commit the live P-256 key in PCR17, the manifest hash in PCR18 and the setup and live auth IDs in PCR19 and PCR20. Lock the full attestable PCR range.
    1) Keep setup keys in memory. Write the Pivot App binary and Manifest Envelope to the Node's filesystem.
    1) Return a `BootStandardAuthResponse` with the setup attestation and public auth key.

4) Each Share Holder sends a `ShareTargetRequest` with their Share Set key ID.
    1) [Verify the setup attestation](attestation_verification.md) in the response, including the manifest hash and the setup auth key ID in PCR19.
    1) Verify the auth key's signature on the target and check the expected manifest hash and `qos/share-post/v1` domain.
    1) Check that the Manifest Envelope has at least `manifest.manifestSet.threshold` valid Manifest Set approvals.
    1) Check that the Share Holder belongs to the Share Set in the manifest.
    1) Perform any required human checks, such as confirming the namespace name, nonce, IAM role, and Manifest Set approvers.

5) Each Share Holder decrypts their local share and encrypts it to the verified
   one-time target. They sign the manifest hash and the SHA-256 digests of the
   target and encrypted envelope for `qos/share-approval/v1`. They send the
   envelope, member ID, public key and signature in a `SharePostAuthRequest`.

6) The Node processes each signed post.
    1) Verify Share Set membership, the member key ID and the signature.
    1) Decrypt the share with the one-time key and record the approval in the local Manifest Envelope.
    1) Add the decrypted share to the provisioning state. Each recorded Share Set approval corresponds to one posted encrypted share; the Node does not separately accept a batch of Share Set approvals before shares are posted. Note the approvals are primarily for audit trail purposes.
    1) If fewer than `manifest.shareSet.threshold` shares have been posted, return `ProvisionResponse { reconstructed: false }`.
    1) Once `manifest.shareSet.threshold` shares have been posted, reconstruct the Quorum Key with Shamir reconstruction. The true cryptographic reconstruction threshold is determined by how the Shamir shares were originally split. `manifest.shareSet.threshold` represents the minimum number of Share Set approvals required before the Node attempts reconstruction, so it should be greater than or equal to the Shamir reconstruction threshold.
    1) Check that the reconstructed Quorum Key ID matches `manifest.namespace.quorumKeyId`. This is the effective cryptographic check for provisioning: if the posted shares cannot reconstruct the intended key, provisioning fails.
    1) Drop the setup keys and write the precommitted live keys to disk.
    1) Write the Quorum Key to the filesystem, at which point the Node will automatically pivot to running the Pivot App.
    1) Return `ProvisionResponse { reconstructed: true }`.

        ```rust
        struct ProvisionResponse {
          reconstructed: bool,
        }
        ```

7) The reaper observes that the Manifest Envelope, Pivot App binary, and Quorum
   Key all exist, then spawns the Pivot App using the manifest's pivot
   configuration, passing the signed command line arguments.
