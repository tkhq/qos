//! All calls must target approved address.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/tempo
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
pub struct PrivateKeyId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct PrivateKey {
	pub id: PrivateKeyId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct TempoTxCallsItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TempoTxCallsItem {
	pub to: TempoTxCallsItemTo,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TempoTx {
	pub calls: Vec<TempoTxCallsItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Tempo {
	pub tx: TempoTx,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub private_key: PrivateKey,
	pub tempo: Tempo,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.private_key.id
				== PrivateKeyId("example_private_key_id".into())
				&& self.tempo.tx.calls.iter().all(|call| {
					call.to.0.eq_ignore_ascii_case(
						&TempoTxCallsItemTo(
							"0x40f008f4c17075EFcA092aE650655f6693AECEd0".into(),
						)
						.0,
					)
				}),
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
		Some(_) => {
			Decision::Deny("docs-tempo-12: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-tempo-12: required input is absent or invalid".into(),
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
		"docs-tempo-12",
		include_str!("../fixtures/docs-tempo-12.json"),
	);
}
