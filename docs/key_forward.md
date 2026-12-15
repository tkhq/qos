## Goal

Boot new QOS nodes without posting Quorum Key shares to them by hand. A new
node gets the Quorum Key from a provisioned node in the same namespace after it
passes the attestation checks.

## Transports

The New Manifest's `keyForwardTransport` sets how the Quorum Key is encrypted.
[Boot Standard](boot_standard.md#transports) lists both values and the
ephemeral keys a boot commits to. A manifest before v3 means
`hpkeP256EphP256`, and the routine below runs as written.

Both nodes need the same `keyForwardTransport`. The Original Node refuses a
New Manifest whose value differs from its Local Manifest's
(`KeyForwardTransportMismatch`). So the first node on a manifest that changes
`keyForwardTransport` boots standard, and an Original Node on
`hpkeMlKem1024EphMlDsa87` never forwards to a P-256 Ephemeral Key.

With `keyForwardTransport` set to `hpkeMlKem1024EphMlDsa87` (v3 manifests
only):

* In step 2 the New Node also makes a one-time ML-KEM-1024+P-384 target for
  `qos/key-forward/v1`, bound to the New Manifest hash and signed by its setup
  ephemeral auth key. It keeps the target's private key in memory only, for at
  most 3 hours. It answers with `BootKeyForwardAuthResponse`, which carries
  the auth key in `ephemeral_auth_key` and the signed target in `target`, each
  as base64url CBOR. A repeat `BootKeyForwardRequest` with the same manifest
  envelope, such as after a lost response, gets a fresh attestation document
  and the same auth key and target. Another envelope gets
  `KeyForwardBootMismatch`. When the target expires, the New Node drops its key
  at the next request and a retry gets no target. Restart the New Node.
* In step 3 the Client sends `ExportKeyToTargetRequest` with the same
  `ephemeral_auth_key` and `target`. With `qos_client`, pass
  `--ephemeral-auth-key-path` and `--key-forward-target-path` to both
  `boot-key-fwd` and `export-key`.
* In step 4 the Original Node checks the v2 setup commitment in PCR16. Before
  it encrypts, it checks that the attested auth key id is the id of
  `ephemeral_auth_key` (`KeyForwardAuthKeyMismatch`), that the auth key signed
  the target (`InvalidKeyForwardTargetSignature`), and that the target is for
  `qos/key-forward/v1` and the New Manifest hash (`KeyForwardTargetMismatch`).
  It then seals the Quorum Key seed to the target with
  `aad = manifest hash ‖ CBOR auth key id`. `encrypted_quorum_key` holds the
  envelope's CBOR.
* `namespace.quorumKeyId` sets the signature type. An ML-DSA-87 quorum key
  signs `encrypted_quorum_key` for `qos/key-forward-auth/v1`, and `signature`
  holds the CBOR signature record. A legacy P-256 quorum key signs with
  `qos_p256`, and `signature` holds that signature.
* In step 6 the New Node verifies the signature before it opens anything. It
  checks an ML-DSA-87 signature with the quorum key from its own key table, and
  a P-256 signature with the `p256LegacyKey` entry of its key table for
  `namespace.quorumKeyId`. It then opens the envelope with the one-time
  target, which opens nothing after that (`NoKeyForwardTarget`), and checks
  that the seed derives `namespace.quorumKeyId`. A refused forward puts the
  New Node in `UnrecoverableError`.

## New terms

* **New Node**: The unprovisioned node that requests the Quorum Key.
* **Original Node**: The provisioned node that the New Node gets the Quorum Key from.
* **Client**: Anything that can send requests to QOS nodes, such as a script that takes a manifest and the New and Original Node addresses and runs the key forward.
* **New Manifest**: The manifest that boots the New Node.
* **Local Manifest**: The manifest that booted the Original Node.
* **Setup Ephemeral Key**: The New Node key that the forwarded Quorum Key is encrypted to, or that signs the one-time target (see Transports). Setup attestations commit this key and the New Manifest hash in PCR16.
* **Live Ephemeral Key**: The New Node key installed after key injection. Live and app attestations commit this key and the New Manifest hash in PCR17.

## Other relevant terms

* **Nonce**: A counter that tracks the latest manifest of a Namespace. Each new manifest for a Namespace has a nonce at least 1 greater than the last one.
* **Pivot App**: The application a Node runs, also called the Enclave Application.

## Routine

In this example, a client makes every request. The nodes do not talk to each
other.

1) The Client sends the New Node a `BootKeyForwardRequest`.

    ```rust
    struct BootKeyForwardRequest {
      manifest_envelope: ManifestEnvelope,
      pivot: Vec<u8>
    }
    ```

2) The New Node:
    1) Checks the signatures over the manifest envelope.
    1) Checks that the Pivot App binary matches the pivot hash in the New Manifest.
    1) Makes the setup and live Ephemeral Keys.
    1) Extends PCR16 with the setup manifest/key commitment, PCR17 with the live manifest/key commitment and PCR18 with the ephemeral-free manifest commitment. It locks the full attestable PCR range before publishing pivot start files.
    1) Writes the setup Ephemeral Key, Pivot App binary and New Manifest Envelope to disk.
    1) Requests a setup attestation with the New Manifest hash in `user_data` and the setup Ephemeral Key public key in `public_key`.
    1) Returns the NSM response with the COSE Sign1 attestation document.

        ```rust
        struct BootKeyForwardResponse {
          nsm_response: NsmResponse,
        }
        ```

3) The Client sends the Original Node an `ExportKeyRequest`.

    ```rust
    struct ExportKeyRequest {
      manifest_envelope: ManifestEnvelope,
      cose_sign1_attestation_document: Vec<u8>
    }
    ```

4) The Original Node:
    1) Checks the document's basic validity (cert chain and so on) against the NSM provider's trust root, which is the AWS Nitro root CA in production. This shows that an AWS NSM made the document recently.
    1) Checks that K Manifest Set members signed the New Manifest.
    1) Checks that the New Manifest has the Local Manifest's Quorum Key.
    1) Checks that the New Manifest has the Local Manifest's Manifest Set, so the signatures come from a trusted set. If a threshold of a Manifest Set is compromised, that set can still boot off an Original Node that uses it. Retire those Original Nodes quickly.
    1) Checks that the New Manifest has the Local Manifest's Namespace. Forwarding only within a Namespace helps stop nonce abuse.
    1) Checks that the New Manifest's nonce is at least the Local Manifest's. On an equal nonce, it also checks that the manifest hashes match. Manifest Set members keep nonces in order across a namespace: they must raise the nonce on every change to the latest manifest.
    1) Checks that `user_data` is the New Manifest hash.
    1) Checks that PCR0, PCR1, PCR2 and PCR3 in the New Manifest match the document. K Manifest Set approvals vouch that PCR0 to PCR2 are a wanted QOS version.
    1) Checks that the document has every PCR in the release-pinned attestable range.
    1) Recomputes the setup manifest/key commitment from the New Manifest hash and the attested `public_key`, and checks it against PCR16.
    1) Checks that the New Manifest's PCR3 is in the Local Manifest. PCR3 is the IAM role of the enclave's EC2 host, which holds the AWS organization's unique ID. This keeps the Quorum Key away from an enclave that another party runs with an otherwise identical setup.
    1) Encrypts the Quorum Key to the setup Ephemeral Key from the document, signs the ciphertext with the Quorum Key, and returns both.

        ```rust
          struct ExportKeyResponse {
            encrypted_quorum_key: Vec<u8>,
            signature: Vec<u8>
          }
        ```

5) The Client sends the encrypted Quorum Key to the New Node.

    ```rust
      struct InjectKeyRequest {
        encrypted_quorum_key: Vec<u8>,
        signature: Vec<u8>
      }
    ```

6) The New Node:
    1) Verifies the signature over `encrypted_quorum_key` against the New Manifest's Quorum Key.
    1) Decrypts the Quorum Key with the setup Ephemeral Key.
    1) Checks that the decrypted Quorum Key public key matches the New Manifest.
    1) Rotates to the precommitted live Ephemeral Key, so the app never reuses the setup key. Later live and app attestations are verified by recomputing PCR17 from the New Manifest hash and the attested live `public_key`.
    1) Writes the Quorum Key to disk. The New Node then pivots to the Pivot App.
    1) Returns an empty `InjectKeyResponse { }`.
