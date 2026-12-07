//! Synthetic tempo predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies/tempo/tempo_test.go#L662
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
pub struct WalletAccountAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct WalletAccount {
	pub address: WalletAccountAddress,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct WalletMembershipsItemAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TempoTxCallsItem {
	pub input: WalletMembershipsItemAddress,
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
#[serde(transparent)]
pub struct WalletMembershipsItemWalletId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct WalletMembershipsItem {
	pub address: WalletMembershipsItemAddress,
	pub wallet_id: WalletMembershipsItemWalletId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub wallet_account: WalletAccount,
	pub tempo: Tempo,
	pub wallet_memberships: Vec<WalletMembershipsItem>,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.wallet_account.address
				== WalletAccountAddress("example_a".into())
				&& self.wallet_memberships.iter().try_any(|membership| {
					Some(
						membership.address
							== WalletMembershipsItemAddress(
								(*self.tempo.tx.calls.get(3)?)
									.input
									.0
									.get(37..77)?
									.into(),
							) && membership.wallet_id
							== WalletMembershipsItemWalletId(
								"example_b".into(),
							),
					)
				})? && self.wallet_memberships.iter().try_any(|membership| {
				Some(
					membership.address
						== WalletMembershipsItemAddress(
							(*self.tempo.tx.calls.get(3)?)
								.input
								.0
								.get(101..141)?
								.into(),
						) && membership.wallet_id
						== WalletMembershipsItemWalletId("example_c".into()),
				)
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
		Some(_) => {
			Decision::Deny("mono-tempo-014: policy refused the request".into())
		}
		None => Decision::Deny(
			"mono-tempo-014: required input is absent or invalid".into(),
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
		"mono-tempo-014",
		include_str!("../fixtures/mono-tempo-014.json"),
	);
}
