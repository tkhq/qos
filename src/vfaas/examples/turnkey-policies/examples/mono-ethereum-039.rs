//! Synthetic ethereum predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/rust/ump/app/src/routes/decider.rs#L13832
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
pub struct EvmTransactionFrom(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionChainId(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransaction {
	pub r#from: EvmTransactionFrom,
	pub chain_id: EvmTransactionChainId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip7702AuthorizationAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip7702AuthorizationChainId(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip7702Authorization {
	pub address: EthEip7702AuthorizationAddress,
	pub chain_id: EthEip7702AuthorizationChainId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Eth {
	pub tx: EvmTransaction,
	pub eip_7702_authorization: EthEip7702Authorization,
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
pub struct Request {
	pub eth: Eth,
	pub wallet: Wallet,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.eth.tx.r#from.0.eq_ignore_ascii_case(
				&EvmTransactionFrom(
					"0xbb7d0cf1ee44aca0bcc0f739b77b935f13aec2fd".into(),
				)
				.0,
			) && self.eth.tx.chain_id == EvmTransactionChainId(4)
				&& self
					.eth
					.eip_7702_authorization
					.address
					.0
					.eq_ignore_ascii_case(
						&EthEip7702AuthorizationAddress(
							"0x6c9b19cb967b563d9d96b341ad4a89a74444c6f1".into(),
						)
						.0,
					) && self.eth.eip_7702_authorization.chain_id
				== EthEip7702AuthorizationChainId(4)
				&& self.wallet.id == WalletId("example_c".into()),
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
			"mono-ethereum-039: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-ethereum-039: required input is absent or invalid".into(),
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
		"mono-ethereum-039",
		include_str!("../fixtures/mono-ethereum-039.json"),
	);
}
