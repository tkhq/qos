//! Enable bitcoin transactions to be sent to <BITCOIN_ADDRESS>.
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
pub struct BitcoinTxOutputsItemAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct BitcoinTxOutputsItem {
	pub address: BitcoinTxOutputsItemAddress,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct BitcoinTx {
	pub outputs: Vec<BitcoinTxOutputsItem>,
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
		Some(self.bitcoin.tx.outputs.iter().all(|o| {
			o.address
				== BitcoinTxOutputsItemAddress(
					"mx6rqTB6YDMnZuBesgv2SfQBhVrFFYnUqW".into(),
				)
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
			Decision::Deny("docs-bitcoin-01: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-bitcoin-01: required input is absent or invalid".into(),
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
		"docs-bitcoin-01",
		include_str!("../fixtures/docs-bitcoin-01.json"),
	);
}
