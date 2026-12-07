//! Require 2 ops-team for cold wallet deposits.
//!
//! Source: https://docs.turnkey.com/solutions/company-wallets/payment-orchestration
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
pub struct TagId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Approver {
	pub tags: Vec<TagId>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct Action(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub action: Action,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct WalletId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Wallet {
	pub id: WalletId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionData(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransaction {
	pub to: EvmTransactionTo,
	pub data: EvmTransactionData,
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
	pub approvers: Vec<Approver>,
	pub activity: Activity,
	pub wallet: Wallet,
	pub eth: Eth,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			(self
				.approvers
				.iter()
				.filter(|user| {
					user.tags.contains(&TagId("example_ops_team_tag_id".into()))
				})
				.count() as u128)
				> 1_u128 && self.activity.action == Action("SIGN".into())
				&& self.wallet.id
					== WalletId("example_omnibus_wallet_id".into())
				&& (self.eth.tx.to.0.eq_ignore_ascii_case(
					&EvmTransactionTo(
						"0xaa8583554cda2c0f6c60466da1eea3647bafe926".into(),
					)
					.0,
				) || EvmTransactionData(
					self.eth.tx.data.0.get(0..10)?.into(),
				) == EvmTransactionData("0xa9059cbb".into())
					&& EvmTransactionData(
						self.eth.tx.data.0.get(34..74)?.into(),
					) == EvmTransactionData(
						"<COLD_WALLET_ADDRESS>abcdefabcdefabcdefa".into(),
					)),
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
        Some(_) => Decision::Deny("docs-company-wallets-payment-orchestration-01: policy refused the request".into()),
        None => Decision::Deny("docs-company-wallets-payment-orchestration-01: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-company-wallets-payment-orchestration-01",
		include_str!(
			"../fixtures/docs-company-wallets-payment-orchestration-01.json"
		),
	);
}
