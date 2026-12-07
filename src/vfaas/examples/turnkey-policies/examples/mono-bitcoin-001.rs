//! Synthetic bitcoin predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/rust/policy/tests/evaluator/ident.rs#L943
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
pub struct BitcoinTxOutputsItemAddressType(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct BitcoinTxOutputsItem {
	pub address_type: BitcoinTxOutputsItemAddressType,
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
		Some(
			(*self.bitcoin.tx.outputs.get(3)?).address_type
				== BitcoinTxOutputsItemAddressType("example_a".into()),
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
			"mono-bitcoin-001: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-bitcoin-001: required input is absent or invalid".into(),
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
		"mono-bitcoin-001",
		include_str!("../fixtures/mono-bitcoin-001.json"),
	);
}
