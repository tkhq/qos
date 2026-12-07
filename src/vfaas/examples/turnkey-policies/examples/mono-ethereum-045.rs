//! Synthetic ethereum predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/tkinfra/internal/agent/paymaster_fleet_sync_test.go#L251
//! See the catalog for provenance and the input trust boundary.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::Deserialize;
#[allow(unused_imports)]
use turnkey_policy_examples::PolicyIterator;
use vfaas_sdk::{Context, Decision, PolicyRequest, policy};

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransaction {
	pub to: EvmTransactionTo,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Eth {
	pub tx: EvmTransaction,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub eth: Eth,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			[
				&EvmTransactionTo(
					"0xbb7d0cf1ee44aca0bcc0f739b77b935f13aec2fd".into(),
				),
				&EvmTransactionTo(
					"0x6c9b19cb967b563d9d96b341ad4a89a74444c6f1".into(),
				),
			]
			.into_iter()
			.try_any(|expected| {
				Some(expected.0.eq_ignore_ascii_case(&self.eth.tx.to.0))
			})?,
		)
	}
}

#[policy]
pub fn evaluate(_context: &Context, request: PolicyRequest) -> Decision {
	let Ok(input) = Request::try_from_slice(&request.input) else {
		return Decision::Deny(
			"input does not match this policy's request type".into(),
		);
	};

	match input.matches() {
		Some(matched) if matched => Decision::Allow,
		Some(_) => Decision::Deny(
			"mono-ethereum-045: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-ethereum-045: required input is absent or invalid".into(),
		),
	}
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"mono-ethereum-045",
		include_str!("../fixtures/mono-ethereum-045.json"),
	);
}
