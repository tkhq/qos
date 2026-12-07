//! Deny Solana transactions sending directly to an address from a table lookup.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/solana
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
pub struct SolanaTxTransfersItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxTransfersItem {
	pub to: SolanaTxTransfersItemTo,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxSplTransfersItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxSplTransfersItem {
	pub to: SolanaTxSplTransfersItemTo,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTx {
	pub transfers: Vec<SolanaTxTransfersItem>,
	pub spl_transfers: Vec<SolanaTxSplTransfersItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Solana {
	pub tx: SolanaTx,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub solana: Solana,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.solana.tx.transfers.iter().any(|t| {
				t.to == SolanaTxTransfersItemTo("ADDRESS_TABLE_LOOKUP".into())
			}) || self.solana.tx.spl_transfers.iter().any(|t| {
				t.to == SolanaTxSplTransfersItemTo(
					"ADDRESS_TABLE_LOOKUP".into(),
				)
			}),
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
		Some(matched) if !matched => Decision::Allow,
		Some(_) => {
			Decision::Deny("docs-solana-12: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-solana-12: required input is absent or invalid".into(),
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
		"docs-solana-12",
		include_str!("../fixtures/docs-solana-12.json"),
	);
}
