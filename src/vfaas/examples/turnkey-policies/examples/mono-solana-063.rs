//! Synthetic solana predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies_test.go#L6095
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
pub struct SolanaTxInstructionsItemDecodedInstructionName(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxInstructionsItemDecodedArgumentsInAmount(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxInstructionsItemDecodedArgumentsMaxOut(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItemDecodedArguments {
	pub in_amount: SolanaTxInstructionsItemDecodedArgumentsInAmount,
	#[serde(rename = "maxOut")]
	pub maxout: SolanaTxInstructionsItemDecodedArgumentsMaxOut,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItemDecoded {
	pub instruction_name: SolanaTxInstructionsItemDecodedInstructionName,
	pub program_call_args: SolanaTxInstructionsItemDecodedArguments,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxInstructionsItem {
	pub program_key: SolanaTxInstructionsItemProgramKey,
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
			self.solana.tx.instructions.iter().any(|i| {
				i.program_key
					== SolanaTxInstructionsItemProgramKey("example_a".into())
					&& i.parsed_instruction_data.instruction_name
						== SolanaTxInstructionsItemDecodedInstructionName(
							"example_b".into(),
						) && i.parsed_instruction_data.program_call_args.in_amount
					== SolanaTxInstructionsItemDecodedArgumentsInAmount(70251)
			}) && self.solana.tx.instructions.iter().any(|i| {
				i.program_key
					== SolanaTxInstructionsItemProgramKey("example_c".into())
					&& i.parsed_instruction_data.instruction_name
						== SolanaTxInstructionsItemDecodedInstructionName(
							"example_d".into(),
						)
			}) && self.solana.tx.instructions.iter().any(|i| {
				i.program_key
					== SolanaTxInstructionsItemProgramKey("example_c".into())
					&& i.parsed_instruction_data.instruction_name
						== SolanaTxInstructionsItemDecodedInstructionName(
							"example_e".into(),
						) && i.parsed_instruction_data.program_call_args.maxout
					== SolanaTxInstructionsItemDecodedArgumentsMaxOut(12061)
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
		Some(matched) if matched => Decision::Allow,
		Some(_) => {
			Decision::Deny("mono-solana-063: policy refused the request".into())
		}
		None => Decision::Deny(
			"mono-solana-063: required input is absent or invalid".into(),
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
		"mono-solana-063",
		include_str!("../fixtures/mono-solana-063.json"),
	);
}
