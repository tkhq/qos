//! Synthetic solana predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/rust/policy/tests/validator/access.rs#L370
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
pub struct SolanaTxInstructionsItemDecodedNamedAccountsSendingAddress(
	pub String,
);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItemDecodedNamedAccounts {
	#[serde(rename = "Sending Address")]
	pub sending_address:
		SolanaTxInstructionsItemDecodedNamedAccountsSendingAddress,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItemDecoded {
	pub named_accounts: SolanaTxInstructionsItemDecodedNamedAccounts,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItem {
	pub parsed_instruction_data: SolanaTxInstructionsItemDecoded,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTx {
	pub instructions: Vec<SolanaTxInstructionsItem>,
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
			(*self.solana.tx.instructions.get(3)?)
				.parsed_instruction_data
				.named_accounts
				.sending_address
				== SolanaTxInstructionsItemDecodedNamedAccountsSendingAddress(
					"example_a".into(),
				),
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
			Decision::Deny("mono-solana-006: policy refused the request".into())
		}
		None => Decision::Deny(
			"mono-solana-006: required input is absent or invalid".into(),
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
		"mono-solana-006",
		include_str!("../fixtures/mono-solana-006.json"),
	);
}
