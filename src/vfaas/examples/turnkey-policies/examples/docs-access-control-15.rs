//! Allow exporting only accounts under m/8797555'/*'/3'/*'.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/access-control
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
pub struct UserId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Approver {
	pub id: UserId,
}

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
	pub approvers: Vec<Approver>,
	pub activity: Activity,
	pub wallet_account: WalletAccount,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.approvers
				.iter()
				.any(|user| user.id == UserId("example_user_id".into()))
				&& self.activity.kind
					== ActivityKind("EXPORT_WALLET_ACCOUNT".into())
				&& (self.wallet_account.path_indexes.len() as u128) == 4_u128
				&& (*self.wallet_account.path_indexes.get(0)?)
					== WalletAccountPathIndexesItem(8797555)
				&& (*self.wallet_account.path_indexes.get(2)?)
					== WalletAccountPathIndexesItem(3)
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
			"docs-access-control-15: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-access-control-15: required input is absent or invalid"
				.into(),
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
		"docs-access-control-15",
		include_str!("../fixtures/docs-access-control-15.json"),
	);
}
