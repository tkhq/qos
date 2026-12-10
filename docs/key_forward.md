## Goal

Boot new QOS nodes without manually submitting Quorum Key shares to new nodes. Instead, a new QOS node should be able to receive a Quorum Key from another, already provisioned node after passing the cryptographic attestation check. The new QOS nodes must be in the same namespace as the ones they are requesting the Quorum Key from.

## Transports

The New Manifest's `key_forward_transport` selects how the Quorum Key is
encrypted (see [Boot Standard](boot_standard.md#transports) for both values
and the ephemeral keys a boot commits to). A manifest before v3 means
`QOS-HPKE-P256-EPH-P256`, and the routine below runs as written.

A key forward needs the same `key_forward_transport` on both nodes: the
Original Node refuses a New Manifest whose value differs from its Local
Manifest's (`KeyForwardTransportMismatch`). The first node on a manifest that
changes `key_forward_transport` therefore boots standard.

With `key_forward_transport = QOS-HPKE-ML-KEM-1024-EPH-ML-DSA-87` (v3
manifests only):

* In step 2 the New Node also makes a one-time ML-KEM-1024 target for
  `qos/key-forward/v1`, bound to the New Manifest hash and signed by its setup
  ephemeral auth key. It keeps the target's private key in memory only.
  It answers with `BootKeyForwardAuthResponse`, which carries the auth key
  JWK in `ephemeral_auth_key` and the signed target in `target`.
* In step 3 the Client sends `ExportKeyToTargetRequest`, which carries the
  same `ephemeral_auth_key` and `target`. With `qos_client`, pass `--ephemeral-auth-key-path` and
  `--key-forward-target-path` to both `boot-key-fwd` and `export-key`.
* In step 4 the Original Node checks the v2 setup commitment in PCR16. Before
  it encrypts, it makes the sender checks: the attested auth key id is the id
  of `ephemeral_auth_key` (`KeyForwardAuthKeyMismatch`), the auth key signed
  the target (`InvalidKeyForwardTargetSignature`), and the target is for
  `qos/key-forward/v1` and the New Manifest hash
  (`KeyForwardTargetMismatch`). It then seals the Quorum Key seed to the
  target with `aad = manifest hash ‖ auth key id`. `encrypted_quorum_key` holds
  the envelope's JSON.
* The signature type follows `namespace.quorum_key`. An ML-DSA-87 quorum key
  signs `encrypted_quorum_key` under `qos/key-forward-auth/v1`, and
  `signature` holds the JWS. A legacy P-256 quorum key signs it with
  `qos_p256`; for a v3 New Manifest, `signature` holds the 130-byte P-256
  quorum public key followed by that signature.
* In step 6 the New Node verifies the signature before it opens anything: an
  ML-DSA-87 signature with the quorum key from its own key table, and a P-256
  signature with the public key carried in `signature`, once it checks that
  this key's id is `namespace.quorum_key` (`WrongQuorumKey` otherwise). It
  then opens the envelope with the one-time target, which then opens nothing
  else, and checks that the seed derives `namespace.quorum_key`.

## New terms

* **New Node**: The un-provisioned node, requesting a Quorum Key.
* **Original Node**: The fully provisioned node that the Quorum Key is requested from.
* **Client**: An entity that can make arbitrary requests to QOS nodes. For the sake of having a concrete mental model in the below descriptions, we can think of the client as a script that takes as inputs a manifest and the IP address of the New Node + Original Node, and makes the necessary requests to complete the key forwarding process.
* **New Manifest**: The manifest used to boot the New Node.
* **Local Manifest**: The manifest used to boot the Original Node. It is local relative to the Original Node.
* **Setup Ephemeral Key**: The New Node key used as the encryption target for the forwarded Quorum Key, or that signs its one-time target (see Transports). Setup attestations commit this key and the New Manifest hash in PCR16.
* **Live Ephemeral Key**: The New Node key installed after key injection. Live/app attestations commit this key and the New Manifest hash in PCR17.

## Other relevant terms

* **Nonce**: A strictly monotonically increasing counter used to track the latest manifest of a Namespace. Concretely, anytime a new manifest is created for a Namespace, we expect it to have a Nonce 1 greater than the previous most recent manifest.
* **Pivot App**: The application a Node is intended to run. The application is also commonly referred to as an Enclave Application.

## Routine

The details for how QOS nodes communicate with each other can vary, but for the sake of this example we assume that all requests will be made from a client and nodes do not communicate directly with each other.

1) The New Node gets a `BootKeyForwardRequest` from the Client.

    ```rust
    struct BootKeyForwardRequest {
      manifest_envelope: ManifestEnvelope,
      pivot: Vec<u8>
    }
    ```

2) The New Node processes the request by performing the following steps:
    1) Check signatures over the manifest envelope.
    1) Check that the submitted Pivot App binary matches the pivot hash in the New Manifest.
    1) Generate the setup Ephemeral Key and live Ephemeral Key.
    1) Extend PCR16 with the setup manifest/key commitment, PCR17 with the live manifest/key commitment and PCR18 with the ephemeral-free manifest commitment, then lock the full attestable PCR range before publishing pivot start files.
    1) Write the setup Ephemeral Key, Pivot App binary, and New Manifest Envelope to the New Node's filesystem.
    1) Make a setup attestation request, placing the New Manifest hash in the `user_data` field and the setup Ephemeral Key public key in the `public_key` field.
    1) Return the NSM Response containing COSE Sign1 encoded attestation document.

        ```rust
        struct BootKeyForwardResponse {
          nsm_response: NsmResponse,
        }
        ```

3) The Original Node gets a `ExportKeyRequest` from the Client.

    ```rust
    struct ExportKeyRequest {
      manifest_envelope: ManifestEnvelope,
      cose_sign1_attestation_document: Vec<u8>
    }
    ```

4) The Original Node processes the request by performing the following steps:
    1) Check the basic validity of the attestation doc (cert chain etc) against the trust root reported by the NSM provider: the AWS Nitro root CA in production. This ensures that the attestation document is actually from an AWS controlled NSM module and the document's timestamp was recent.
    1) Check the signatures over the New Manifest. Ensures that K Manifest Set Members approved the New Manifest.
    1) Check that the Quorum Key of the Local Manifest matches the Quorum Key of the New Manifest. This ensures the request is for the correct Quorum Key.
    1) Check that the Manifest Set of the New Manifest matches the Manifest Set of the Local Manifest. Ensures that the signatures are from a trusted Manifest Set. Note that there is still a vulnerability here if we try to retire a Manifest Set because a critical threshold of it was compromised - that malicious Manifest Set could boot off of an Original Node - thus it's important to retire all Original Nodes ASAP that use compromised Manifest Sets.
    1) Check that the Namespace of the Local Manifest matches the namespace of the New Manifest. Namespaces are a social construct, but we only want to allow forwarding a Quorum Key to Nodes in the same Namespace to help ensure that the nonce is not abused.
    1) Check that the nonce of the New Manifest is greater than or equal to the nonce of the Local Manifest. If they have the same nonce, we check that the Local Manifest has the same hash as an extra measure. Note that while the nonce is verified programmatically in this routine, its maintenance relative to other manifests in the namespace is a social coordination problem and is meant to be solved by the Manifest Set Members approving the manifest. In other words, we rely on the Manifest Set Members to correctly increment the nonce when any change is made to the latest manifest for a namespace.
    1) Check that the hash of the new manifest is in the `user_data` field of the attestation doc.
    1) Check that PCR0, PCR1, PCR2, and PCR3 in the New Manifest match the PCRs in the attestation document. This ensures the New Manifest was used against a Nitro enclave booted with the intended version of QOS. Note that we assume the values for PCR{0, 1, 2} correspond to a desired version of QOS because the Manifest Set Members had K approvals.
    1) Check that every PCR in the release-pinned attestable range is present in the attestation document.
    1) Recompute the setup manifest/key commitment from the New Manifest hash and the attested `public_key`, then check that it matches PCR16.
    1) Check that PCR3 in the New Manifest is in the Local Manifests. PCR3 is the IAM role assigned to the EC2 host of the enclave. An IAM role contains an AWS organization's unique ID. By only using the approved PCR3 value we ensure that we only ever send the Quorum Key to an enclave that is controlled by the operator, not an enclave that some malicious entity runs that is otherwise configured identically to one of the operator's enclaves.
    1) Return the Quorum Key encrypted to the New Node's setup Ephemeral Key extracted from the attestation document and a signature over the encrypted payload. The Original Node uses its Quorum Key to create the signature.

        ```rust
          struct ExportKeyResponse {
            encrypted_quorum_key: Vec<u8>,
            signature: Vec<u8>
          }
        ```

5) The Client takes the encrypted Quorum Key and constructs.

    ```rust
      struct InjectKeyRequest {
        encrypted_quorum_key: Vec<u8>,
        signature: Vec<u8>
      }
    ```

6) The New Node processes the request by performing the following steps:
    1) Verify the signature over the `encrypted_quorum_key` against the Quorum Key specified in the New Manifest.
    1) Decrypt the encrypted Quorum Key in the request with the setup Ephemeral Key.
    1) Check that the decrypted Quorum Key public key matches the one specified in the New Manifest.
    1) Rotate to the precommitted live Ephemeral Key so app-level uses do not reuse the setup key that protected key injection. Later live/app attestations are verified by recomputing PCR17 from the New Manifest hash and the attested live `public_key`.
    1) Write the Quorum Key to the file system, at which point New Node will automatically pivot to running the Pivot App.
    1) Return `InjectKeyResponse { }` (an empty struct) to signify that it was successful.
