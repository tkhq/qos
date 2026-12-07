# Draft PRD · TVC Verifiable Functions

A wallet developer needs a Stellar transaction policy for one customer. Today, that request is too narrow to justify Turnkey building native parser support, and too small for the customer to justify an always-on TVC enclave. **TVC Verifiable Functions would let the developer write the policy in Rust, publish it as WebAssembly, and pay for execution time.** They could roll out a new version without redeploying an enclave. On every call, the wallet could verify which version ran, what it received, and what it returned.

The target is developers whose workloads require verifiable execution, can run without customer secrets, and would otherwise be priced out of TVC.

## Two customer workflows

| Use case | What the developer can do |
|---|---|
| **Stellar wallet policy** | A wallet team writes a function that parses a Stellar transaction and allows a payment only when its destination and amount satisfy the customer’s rules. Before signing, the wallet checks that the verdict came from an approved policy version and applies to the exact transaction awaiting signature. |
| **Transaction previews like Anchorage Digital’s VisualSign** | Anchorage already runs its open-source parser on TVC. It turns raw transaction bytes into a human-readable preview, so a wallet can show a user what they are about to sign and verify which parser produced it. The parsing step is a candidate for Verifiable Functions. A lower-volume wallet could use the same pattern while keeping signing keys in its existing custody system. [AWS architecture walkthrough](https://aws.amazon.com/blogs/architecture/how-anchorage-digital-and-turnkey-verify-code-with-aws-nitro-enclaves/) · [Anchorage’s parser](https://github.com/anchorageoss/visualsign-parser) |

## Publish a version

The developer registers a build with TVC. Separately, trusted operators publish which build hashes their quorum approves for the application and which it has revoked. **Customers would initially host this public registry.** Turnkey could offer hosting later. The operators’ signatures let a verifier check their decisions regardless of who serves the registry.

```mermaid
sequenceDiagram
    actor Dev as Developer
    participant TVC as TVC Verifiable Functions
    participant Ops as Customer's operator quorum
    participant Reg as Customer-hosted public registry

    Dev->>TVC: Register Wasm build with hash H
    Dev->>Ops: Submit application version H for review
    Ops->>Reg: Publish signed approval for this application and H
    opt Operators later revoke this version
        Ops->>Reg: Publish signed revocation for H
    end
```

## Verify a result before using it

TVC attests to an execution. The customer’s operators decide which application versions the wallet should trust. The wallet checks both before acting on the result.

```mermaid
sequenceDiagram
    participant W as Wallet
    participant TVC as TVC Verifiable Functions
    participant Reg as Customer-hosted public registry

    W->>TVC: Run version H on transaction T
    TVC-->>W: Result R and attestation binding H, hash(T), hash(R)
    W->>Reg: Fetch approvals and revocations for the application
    Reg-->>W: Operator-signed records
    W->>W: Verify attestation and match H, T, and R
    W->>W: Use R only if the trusted quorum approves H and H is unrevoked
```

## Decision before launch

**Would this bring in customers who would otherwise pass on TVC, while preserving growth in dedicated TVC spend?** Stellar is the acquisition case. VisualSign shows the technical fit, and also why a workload that *could* migrate is not necessarily one Turnkey should encourage to migrate.

Before committing to production, Product needs to identify the usage level at which dedicated TVC should become the better purchase and decide which limits should distinguish the offerings. The commercial test is whether new and growing customer spend would outweigh recurring dedicated TVC revenue lost to downgrades. Pricing and specific limits remain open.
