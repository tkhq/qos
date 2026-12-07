//! Only allow spending of a single bitcoin transaction input.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/bitcoin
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
pub struct BitcoinTxInputsItemTxId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct BitcoinTxInputsItemVout(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct BitcoinTxInputsItem {
	pub tx_id: BitcoinTxInputsItemTxId,
	pub vout: BitcoinTxInputsItemVout,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct BitcoinTx {
	pub inputs: Vec<BitcoinTxInputsItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Bitcoin {
	pub tx: BitcoinTx,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub bitcoin: Bitcoin,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(self.bitcoin.tx.inputs.iter().all(|i| {
			i.tx_id == BitcoinTxInputsItemTxId("example_tx_id_of_utxo".into())
				&& i.vout == BitcoinTxInputsItemVout(37)
		}))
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
			Decision::Deny("docs-bitcoin-03: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-bitcoin-03: required input is absent or invalid".into(),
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
		"docs-bitcoin-03",
		include_str!("../fixtures/docs-bitcoin-03.json"),
	);
}
