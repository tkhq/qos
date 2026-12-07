//! Synthetic ethereum predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies_test.go#L3226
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
pub struct WalletMembershipsItemWalletId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Wallet {
	pub id: WalletMembershipsItemWalletId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionFunctionName(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct WalletMembershipsItemAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransactionArguments {
	pub spender: WalletMembershipsItemAddress,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransaction {
	pub function_name: EvmTransactionFunctionName,
	pub contract_call_args: EvmTransactionArguments,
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
pub struct WalletMembershipsItem {
	pub address: WalletMembershipsItemAddress,
	pub wallet_id: WalletMembershipsItemWalletId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub wallet: Wallet,
	pub eth: Eth,
	pub wallet_memberships: Vec<WalletMembershipsItem>,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.wallet.id == WalletMembershipsItemWalletId("example_a".into())
				&& self.eth.tx.function_name
					== EvmTransactionFunctionName("example_b".into())
				&& self.wallet_memberships.iter().try_any(|membership| {
					Some(
						membership.address.0.eq_ignore_ascii_case(
							&self.eth.tx.contract_call_args.spender.0,
						) && membership.wallet_id == self.wallet.id,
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
		Some(_) => Decision::Deny(
			"mono-ethereum-063: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-ethereum-063: required input is absent or invalid".into(),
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
		"mono-ethereum-063",
		include_str!("../fixtures/mono-ethereum-063.json"),
	);
}
