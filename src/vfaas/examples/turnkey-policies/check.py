#!/usr/bin/env python3
"""Run the policy fixtures on the host and through each compiled WASM entry point."""

import os
from pathlib import Path
import subprocess

examples = Path(__file__).resolve().parent
repo = examples.parents[3]
target = Path(os.environ.get("CARGO_TARGET_DIR", examples / "target")).resolve()
cases = target / "policy-cases"
environment = {**os.environ, "CARGO_TARGET_DIR": str(target), "VFAAS_CASE_OUT": str(cases)}

subprocess.run(
    ["cargo", "test", "--manifest-path", str(examples / "Cargo.toml"),
     "--lib", "--test", "policies", "--no-fail-fast"],
    env=environment, check=True,
)
subprocess.run(
    ["cargo", "build", "--manifest-path", str(examples / "Cargo.toml"),
     "--release", "--target", "wasm32-unknown-unknown", "--examples"],
    env=environment, check=True,
)
subprocess.run(
    ["cargo", "run", "--manifest-path", str(repo / "Cargo.toml"), "-p", "integration",
     "--example", "check_policy_wasm", "--", str(examples),
     str(target / "wasm32-unknown-unknown/release/examples"), str(cases)],
    check=True,
)
