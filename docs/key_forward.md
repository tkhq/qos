## Goal

Boot new QOS nodes without manually submitting Quorum Key shares to new nodes. Instead, a new QOS node should be able to receive a Quorum Key from another, already provisioned node after passing the cryptographic attestation check. The new QOS nodes must be in the same namespace as the ones they are requesting the Quorum Key from.

Both nodes must agree on `keyForwardTransport`. The [v3 example](boot_standard.md#manifest-v3-workloads) uses hybrid encryption.
Changing it requires [Boot Standard](boot_standard.md).

## New terms

* **New Node**: The un-provisioned node, requesting a Quorum Key.
* **Original Node**: The fully provisioned node that the Quorum Key is requested from.
* **Client**: An entity that can make arbitrary requests to QOS nodes. For the sake of having a concrete mental model in the below descriptions, we can think of the client as a script that takes as inputs a manifest and the IP address of the New Node + Original Node, and makes the necessary requests to complete the key forwarding process.
* **New Manifest**: The manifest used to boot the New Node.
* **Local Manifest**: The manifest used to boot the Original Node. It is local relative to the Original Node.
* **Setup Ephemeral Key**: The New Node signs its one-time target with its setup auth key. PCR19 binds the setup auth key ID to the New Manifest hash.
* **Live Ephemeral Key**: PCR17 binds the live P-256 key and PCR20 binds the live ML-DSA auth key ID to the New Manifest hash.

## Other relevant terms

* **Nonce**: A strictly monotonically increasing counter used to track the latest manifest of a Namespace. Concretely, anytime a new manifest is created for a Namespace, we expect it to have a Nonce 1 greater than the previous most recent manifest.
* **Pivot App**: The application a Node is intended to run. The application is also commonly referred to as an Enclave Application.

## Routine

The details for how QOS nodes communicate with each other can vary, but for the sake of this example we assume that all requests will be made from a client and nodes do not communicate directly with each other.

1) The New Node gets a `BootKeyForwardRequest` from the Client.

    ```rust
    struct BootKeyForwardRequest {
      manifest_envelope: ManifestEnvelopeV3,
      pivot: Vec<u8>
    }
    ```

2) The New Node processes the request by performing the following steps:
    1) Check signatures over the manifest envelope.
    1) Check that the submitted Pivot App binary matches the pivot hash in the New Manifest.
    1) Generate the setup Ephemeral Key and live Ephemeral Key.
    1) Leave PCR16 at zero. Commit the live P-256 key in PCR17, the manifest hash in PCR18 and the setup and live auth IDs in PCR19 and PCR20. Lock the full attestable PCR range.
    1) Keep setup keys in memory. Write the Pivot App binary and New Manifest Envelope to the New Node's filesystem.
    1) Sign a one-time encryption target for `qos/key-forward/v1` and the New Manifest hash. Keep the private key in memory.
    1) Return the setup attestation, public auth key and signed target in `BootKeyForwardAuthResponse`.

3) The Client passes the New Manifest Envelope and these three values to the
   Original Node in an `ExportKeyToTargetRequest`. With `qos_client`, pass
   `--ephemeral-auth-key-path` and `--key-forward-target-path` to both
   `boot-key-fwd` and `export-key`.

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
    1) [Verify the setup commitment](attestation_verification.md) in PCR19 and check the supplied auth key against the attested ID.
    1) Check that PCR3 in the New Manifest is in the Local Manifests. PCR3 is the IAM role assigned to the EC2 host of the enclave. An IAM role contains an AWS organization's unique ID. By only using the approved PCR3 value we ensure that we only ever send the Quorum Key to an enclave that is controlled by the operator, not an enclave that some malicious entity runs that is otherwise configured identically to one of the operator's enclaves.
    1) Verify the target signature, the `qos/key-forward/v1` domain and the New Manifest hash.
    1) Encrypt the Quorum Key seed to the verified target.

        ```rust
          struct ExportKeyResponse {
            encrypted_quorum_key: Vec<u8>,
          }
        ```

5) The Client sends the encrypted Quorum Key to the New Node.

    ```rust
      struct InjectKeyRequest {
        encrypted_quorum_key: Vec<u8>,
      }
    ```

6) The New Node processes the request by performing the following steps:
    1) Decrypt the encrypted Quorum Key in the request with the one-time private key.
    1) Derive the Quorum Key ID from the decrypted seed and require it to match `namespace.quorumKeyId` before installing it. This checks the seed without identifying the sender.
    1) Drop the setup keys and write the precommitted live keys to disk.
    1) Write the Quorum Key to the file system, at which point New Node will automatically pivot to running the Pivot App.
    1) Return `InjectKeyResponse { }` (an empty struct) to signify that it was successful.
