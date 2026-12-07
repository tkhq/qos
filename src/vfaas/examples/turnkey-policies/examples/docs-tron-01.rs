//! Enable Tether TRC-20 transfers on the Nile Testnet for the Tether contract address: 'TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf'.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/tron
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
pub struct TronTxContractItemContractAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct TronTxContractItemData(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TronTxContractItem {
	pub contract_address: TronTxContractItemContractAddress,
	pub data: TronTxContractItemData,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TronTx {
	pub contract: Vec<TronTxContractItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Tron {
	pub tx: TronTx,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub tron: Tron,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			(*self.tron.tx.contract.get(0)?).contract_address
				== TronTxContractItemContractAddress(
					"TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf".into(),
				) && TronTxContractItemData(
				(*self.tron.tx.contract.get(0)?).data.0.get(0..8)?.into(),
			) == TronTxContractItemData("a9059cbb".into()),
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
			Decision::Deny("docs-tron-01: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-tron-01: required input is absent or invalid".into(),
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
		"docs-tron-01",
		include_str!("../fixtures/docs-tron-01.json"),
	);
}
