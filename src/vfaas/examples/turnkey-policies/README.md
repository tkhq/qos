# Turnkey policies as vfaas functions

Runnable Rust translations of Turnkey's public policy examples and sanitized
application policies and valid test predicates from `mono`. Each file exports its
own `#[policy]` entry point and compiles into a separate WASM artifact.

Start with the [catalog](CATALOG.md). The [machine-readable catalog](catalog.json)
also records source links, including commit-pinned references into `mono`.

## Build and test

From this directory:

```sh
rustup target add wasm32-unknown-unknown
cargo test --lib --test policies
cargo build --release --target wasm32-unknown-unknown --example docs-bitcoin-04
```

The artifact is
`target/wasm32-unknown-unknown/release/examples/docs_bitcoin_04.wasm`.
It exports `alloc`, `memory`, and `__vfaas_evaluate`, using the existing vfaas ABI.
Choose another example name from the catalog to build that policy instead.

Run the host fixtures, build every WASM artifact, and execute the same fixtures
through Wasmtime:

```sh
python3 check.py
```

The host tests export Borsh inputs under `target/policy-cases/` for this check.
The checker uses fresh, fuel-limited instances and verifies both permitted and
refused executions, including malformed input. No enclave or credentials are
needed. All host policies run in one test binary to avoid launching hundreds of
separate processes.

## Inputs and decisions

Each policy defines its own typed `Request`, containing the fields it inspects.
Serialize that type with Borsh into `PolicyRequest.input`; a program paired with
the policy must accept the same layout. These are typed views of the source
requests, rather than parsers for Turnkey API JSON or raw blockchain transactions.
Count-only collections carry opaque identifiers. Decoded argument maps and
heterogeneous call tuples become named Rust fields.

An allow example permits execution when its predicates match. A deny example
refuses execution when its predicates match and otherwise passes the request on.
That makes deny examples useful as individual guards; passing such a guard is
not equivalent to finding an allow policy in Turnkey's complete policy engine.
The examples do not implement root-quorum bypass, policy-set precedence, pending
consensus, session permissions, or policy administration.

Out-of-range indexing and invalid time inputs produce a denial when accessed.
Quantifiers preserve short-circuit behavior, including `all` being true for an
empty collection. Protocol-defined Ethereum address comparisons ignore case;
Solana identifiers remain case-sensitive. Fixtures exercise these distinctions.

**The supplied context is a fixture, not an authentication proof.** The current
vfaas SDK provides no authenticated user/credential set, verified wallet registry,
transaction parser, or trusted clock. Approvers, tags, credential properties,
decoded transaction fields, wallet memberships, and time are explicit inputs in
these examples. A real authorization integration must derive and authenticate
those fields before evaluating the policy, including deduplicating approvers.
An enclave signature proves which supplied input was evaluated; it does not
authenticate claims inside that input.

## Coverage and sanitization

The collection includes all JSON policy definitions on the dedicated public
policy-example pages, plus policy definitions from other public feature and
solution guides. The co-signing walkthrough configures a root quorum rather than
defining a separate policy expression.

The `mono` collection includes complete dashboard, onboarding, and paymaster
templates, plus individual predicates exercised by valid tests. The catalog
distinguishes complete policies from isolated test predicates. Repeated literal
variants of a test pattern share an example and retain their source references.
Malformed expressions, negative type-validation fixtures, request wrappers that
add no distinct predicate, and partial strings used only in assertions are not
runnable policy examples. Parser-only tests allowing structurally
inconsistent dynamic accesses are also excluded.

For `mono`, identifiers, addresses, labels, numeric policy literals, timestamps,
and schedules have synthetic replacements. This includes numeric indexes and
slice offsets, so the synthetic request may select a different element than its
source. Protocol names, Rust/ABI representation constants, and provenance
references are retained. No original-to-synthetic value mapping is stored here.
Fixtures use the replacement values and are not production requests.

The existing demo's `xtask` registry is unchanged. These artifacts can be bound
to compatible programs through the existing artifact/ruleset protocol; they do
not add live deployment configuration or upload any policies.
