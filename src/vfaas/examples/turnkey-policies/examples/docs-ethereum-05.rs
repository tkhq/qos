//! Allow executeBatch — max 2 calls to whitelisted contract.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/ethereum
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
pub struct EvmTransactionFunctionName(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionArgumentsCallsItemTarget(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EvmTransactionArgumentsCallsItemValue(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransactionArgumentsCallsItem {
	pub target: EvmTransactionArgumentsCallsItemTarget,
	pub value: EvmTransactionArgumentsCallsItemValue,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransactionArguments {
	pub calls: Vec<EvmTransactionArgumentsCallsItem>,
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
pub struct Request {
	pub eth: Eth,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.eth.tx.function_name
				== EvmTransactionFunctionName("executeBatch".into())
				&& (self.eth.tx.contract_call_args.calls.len() as u128)
					<= 2_u128 && self.eth.tx.contract_call_args.calls.iter().all(
				|call| {
					call.target.0.eq_ignore_ascii_case(
						&EvmTransactionArgumentsCallsItemTarget(
							"0x6eb6414a38c9b8a3e739c6ff462bc1852a15e40b".into(),
						)
						.0,
					) && call.value == EvmTransactionArgumentsCallsItemValue(0)
				},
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
		Some(_) => Decision::Deny(
			"docs-ethereum-05: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-ethereum-05: required input is absent or invalid".into(),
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
		"docs-ethereum-05",
		include_str!("../fixtures/docs-ethereum-05.json"),
	);
}
