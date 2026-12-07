# Draft PRD · TVC Verifiable Functions

Customers pay for execution time. Their operators publish Rust functions as WebAssembly and ship updates without redeploying an enclave. Each call returns proof of which code ran on which input and what it returned.

## Use cases

- **Stellar policies.** A wallet operator writes a parser for one customer’s payment limits. The wallet verifies the verdict before signing. Turnkey can serve that customer without building native Stellar parsing.
- **Transaction previews.** Anchorage Digital’s VisualSign parser runs on dedicated TVC and turns transaction bytes into a human-readable preview. A low-volume wallet could run a similar parser on demand and keep signing keys in custody. [AWS case study](https://aws.amazon.com/blogs/architecture/how-anchorage-digital-and-turnkey-verify-code-with-aws-nitro-enclaves/) · [VisualSign parser](https://github.com/anchorageoss/visualsign-parser)

## Publish a version with a 2-of-2 quorum

Customers host the public approval and revocation registry initially. Turnkey could host it later.

```mermaid
sequenceDiagram
    actor A as Operator 1 (publisher)
    actor B as Operator 2 (co-signer)
    participant TVC as TVC Verifiable Functions
    participant Reg as Customer-hosted public registry

    A->>A: Build Wasm and sign approval for version H
    A->>B: Send build and approval for review
    B-->>A: Verify build hash H and sign the same approval
    A->>TVC: Register build H with both operators’ approvals
    A->>Reg: Publish approval for H with both signatures
    opt Operators later revoke H
        A->>B: Send signed revocation for H
        B-->>A: Sign the same revocation
        A->>Reg: Publish signed revocation
    end
```

## Verify a result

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
    W->>W: Use R only if both trusted operators approved H and H is unrevoked
```

## Decision before launch

Target workloads that use no customer secrets and are too small to justify an always-on enclave. Before launch, Product must decide when dedicated TVC becomes the better purchase and which limits would protect recurring TVC revenue.
