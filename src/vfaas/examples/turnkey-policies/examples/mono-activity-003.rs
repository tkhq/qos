//! Synthetic activity predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/rust/policy/tests/validator/ident.rs#L572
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
pub struct ActivityKind(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub kind: ActivityKind,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct WalletAccountPathIndexesItem(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct WalletAccount {
	pub path_indexes: Vec<WalletAccountPathIndexesItem>,
	pub path_hardened: Vec<bool>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub activity: Activity,
	pub wallet_account: WalletAccount,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.activity.kind == ActivityKind("EXPORT_WALLET_ACCOUNT".into())
				&& (self.wallet_account.path_indexes.len() as u128) == 7_u128
				&& (*self.wallet_account.path_indexes.get(3)?)
					== WalletAccountPathIndexesItem(97407)
				&& (*self.wallet_account.path_indexes.get(5)?)
					== WalletAccountPathIndexesItem(6)
				&& self
					.wallet_account
					.path_hardened
					.iter()
					.all(|h| (*h) == true),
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
			"mono-activity-003: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-activity-003: required input is absent or invalid".into(),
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
		"mono-activity-003",
		include_str!("../fixtures/mono-activity-003.json"),
	);
}
