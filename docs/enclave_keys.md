# Enclave Keys

This document is for QOS app authors who need to decide which enclave key to
use from a pivot app. It explains how the reaper, pivot app, manifest, quorum
key, and ephemeral key fit together.

For Boot Proof and App Proof concepts and verification details, see Turnkey's
[Proofs and Verification](https://docs.turnkey.com/features/verifiable-cloud/proofs-and-verification)
documentation. For the control-task and app-start mechanics, see
[QOS Networking](networking.md).

## Runtime Shape

A QOS enclave contains the reaper and the pivot app. The reaper owns the QOS
control path, writes the boot state files through QOS handles, and starts the
pivot app only after the manifest, pivot binary, and quorum key are present.

```mermaid
flowchart TB
    subgraph Enclave["QOS enclave"]
        Reaper["reaper"]
        Files["files<br/>/qos.ephemeral.key<br/>/qos.ephemeral-auth.key<br/>/qos.quorum.key"]
        Pivot["pivot app"]

        Reaper -->|"write"| Files
        Reaper -->|"starts"| Pivot
        Files -->|"reads"| Pivot
    end

    subgraph Evidence["verifier evidence"]
        SetupEvidence["setup evidence<br/>attestation doc<br/>manifest<br/>setup auth ID<br/>PCR19"]
        LiveEvidence["live evidence<br/>attestation doc<br/>manifest<br/>live keys<br/>PCR17 and PCR20"]
        AppEvidence["app evidence<br/>app payload<br/>live key sig"]
        AppVerification["app verification<br/>app key matches<br/>PCR17 public key"]

        LiveEvidence --> AppVerification
        AppEvidence --> AppVerification
    end

    Reaper -->|"exposes"| SetupEvidence
    Reaper -->|"exposes"| LiveEvidence
    Pivot -->|"returns"| AppEvidence
```

The control task (collapsed into the reaper in the above diagram) accepts boot, provisioning, key-forwarding, health, status, and
attestation requests. The pivot app is the application that runs after QOS has
finished provisioning key material.

## Files Available To The App

| File | Contents | App-author use |
| --- | --- | --- |
| `/qos.manifest` | The approved QOS manifest envelope. | Inspect the namespace, nonce, pivot configuration, quorum public key, quorum sets, and enclave PCR configuration. |
| `/qos.ephemeral.key` | The live P-256 key. | Sign enclave results, create App Proofs, and decrypt data encrypted to this specific enclave. |
| `/qos.ephemeral-auth.key` | The v3 live ML-DSA-87 seed. | Derive the live auth key committed in PCR20. |
| `/qos.quorum.key` | The namespace Quorum Key. | Encrypt long-lived state and, when exact enclave attribution is not required, sign long-lived data. |

QOS commits to separate setup and live keys before locking the PCRs.
Setup keys stay in memory. After reconstruction or injection, QOS drops
them and writes the live keys before publishing the Quorum Key.

## Quorum Key

The Quorum Key is the long-lived key for a namespace. Multiple enclaves in the
same namespace can receive the same Quorum Key after they satisfy the QOS
provisioning or key-forwarding protocol.

Use the Quorum Key when the data or identity should survive across enclave
instances, restarts, horizontal scaling, and application upgrades. Common uses:

- encrypting application state that should exist across application versions and enclave instances;
- signing data when the verifier only needs to know that a valid namespace enclave produced the signature.

## Ephemeral Key

PCR17 binds the live P-256 public key to the manifest. PCR20 binds the
live ML-DSA-87 key ID. Setup commitments in PCR16 and PCR19 never authorize
App Proofs.

For App Proofs, verify the signature with the live P-256 key bound by PCR17.

Use the Ephemeral Key when the output needs to be tied to a specific attested
enclave and the code/configuration identified by its manifest. Common uses:

- proving a response came from a particular enclave instance (App Proof);
- decrypting messages or secrets encrypted to this enclave's ephemeral public key.

For App Proof payload design and verifier behavior, see Turnkey's
[Proofs and Verification](https://docs.turnkey.com/features/verifiable-cloud/proofs-and-verification)
documentation.

## Related Docs

- [Proofs and Verification](https://docs.turnkey.com/features/verifiable-cloud/proofs-and-verification)
  explains Boot Proofs, App Proofs, and public verification tooling.
- [QOS Networking](networking.md) explains how the reaper starts the control
  task, bridge tasks, and pivot app.
- [Boot Standard](boot_standard.md) explains provisioning a fresh enclave from
  quorum key shares.
- [Key Forward](key_forward.md) explains provisioning a new enclave from an
  already provisioned enclave in the same namespace.
- [QOS Key Set Specification](../src/qos_p256/SPEC.md) describes the key
  schemes used by QOS keys.
