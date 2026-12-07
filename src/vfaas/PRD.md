# Draft PRD · TVC Verifiable Functions

Developers write Rust functions, publish WebAssembly, and pay for execution time. Each call returns proof of which code ran on which input and what it returned. Developers can ship updates without redeploying an enclave.

## Use cases

- **Stellar policies.** A wallet developer writes a parser for one customer’s payment limits. The wallet verifies the verdict before signing. Turnkey can serve that customer without building native Stellar parsing.
- **Transaction previews.** Anchorage Digital’s VisualSign parser runs on dedicated TVC and turns transaction bytes into a human-readable preview. A low-volume wallet could run a similar parser on demand and keep signing keys in custody. [AWS case study](https://aws.amazon.com/blogs/architecture/how-anchorage-digital-and-turnkey-verify-code-with-aws-nitro-enclaves/) · [VisualSign parser](https://github.com/anchorageoss/visualsign-parser)

## Publish a version

Customers host the public approval and revocation registry initially. Turnkey could host it later.

```mermaid
sequenceDiagram
    actor Dev as Developer (the operator)
    participant TVC as TVC Verifiable Functions
    participant Reg as Customer-hosted public registry

    Dev->>TVC: Register Wasm build with hash H
    Dev->>Reg: Publish signed approval for this application and H
    opt Developer later revokes this version
        Dev->>Reg: Publish signed revocation for H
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
    W->>W: Use R only if the trusted quorum approves H and H is unrevoked
```

## Decision before launch

Target workloads that need verifiable execution, use no customer secrets, and cannot justify an always-on enclave. Product must set the usage crossover and service limits so smaller customers can buy in and growing customers have a reason to choose dedicated TVC.
