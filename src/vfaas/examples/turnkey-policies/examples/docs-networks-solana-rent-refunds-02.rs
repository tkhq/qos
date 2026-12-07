//! networks solana rent refunds policy.
//!
//! Source: https://docs.turnkey.com/features/networks/solana-rent-refunds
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
pub struct SolanaTxInstructionsItemProgramKey(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxInstructionsItemInstructionDataHex(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItem {
	pub program_key: SolanaTxInstructionsItemProgramKey,
	pub instruction_data_hex: SolanaTxInstructionsItemInstructionDataHex,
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
			self.solana.tx.instructions.iter().any(|i| {
				i.program_key
					== SolanaTxInstructionsItemProgramKey(
						"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL".into(),
					)
			}) || self.solana.tx.instructions.iter().any(|i| {
				(i.program_key
					== SolanaTxInstructionsItemProgramKey(
						"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".into(),
					) || i.program_key
					== SolanaTxInstructionsItemProgramKey(
						"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb".into(),
					)) && (i.instruction_data_hex
					== SolanaTxInstructionsItemInstructionDataHex("09".into())
					|| i.instruction_data_hex
						== SolanaTxInstructionsItemInstructionDataHex(
							"11".into(),
						))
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
        Some(_) => Decision::Deny("docs-networks-solana-rent-refunds-02: policy refused the request".into()),
        None => Decision::Deny("docs-networks-solana-rent-refunds-02: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-networks-solana-rent-refunds-02",
		include_str!("../fixtures/docs-networks-solana-rent-refunds-02.json"),
	);
}
