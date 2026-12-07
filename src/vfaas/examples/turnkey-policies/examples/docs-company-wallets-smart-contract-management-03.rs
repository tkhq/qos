//! Temporary: allow upgrade owner to upgrade proxy.
//!
//! Source: https://docs.turnkey.com/solutions/company-wallets/smart-contract-management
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
			self.approvers.iter().any(|user| {
				user.id == UserId("example_upgrade_owner_id".into())
			}) && self.activity.action == Action("SIGN".into())
				&& self.wallet.id
					== WalletId("example_upgrade_wallet_id".into())
				&& self.eth.tx.to.0.eq_ignore_ascii_case(
					&EvmTransactionTo(
						"0xb54971f1962b4e6051494ec67f65c35be2447f69".into(),
					)
					.0,
				) && EvmTransactionData(self.eth.tx.data.0.get(0..10)?.into())
				== EvmTransactionData("0x3659cfe6".into()),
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
        Some(_) => Decision::Deny("docs-company-wallets-smart-contract-management-03: policy refused the request".into()),
        None => Decision::Deny("docs-company-wallets-smart-contract-management-03: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-company-wallets-smart-contract-management-03",
		include_str!(
			"../fixtures/docs-company-wallets-smart-contract-management-03.json"
		),
	);
}
