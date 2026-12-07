//! Allow disperse to whitelisted recipients only.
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
pub struct EvmTransactionArgumentsRecipientsItem(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EvmTransactionArguments {
	pub recipients: Vec<EvmTransactionArgumentsRecipientsItem>,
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
		Some(self.eth.tx.function_name == EvmTransactionFunctionName("disperse".into()) && self.eth.tx.contract_call_args.recipients.iter().try_all(|addr| Some([&EvmTransactionArgumentsRecipientsItem("0x06024244d694084c6fd67b6469dfa6b64ea8cc4c".into()), &EvmTransactionArgumentsRecipientsItem("0x8f45160e0f81d4eb3e7cf24a9f00cbce98000160".into()), &EvmTransactionArgumentsRecipientsItem("0xa65489642707f9e5b4e86106e5b8fab8499e1bc1".into())].into_iter().try_any(|expected| Some(expected.0.eq_ignore_ascii_case(&(*addr).0)))?))?)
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
			"docs-ethereum-06: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-ethereum-06: required input is absent or invalid".into(),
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
		"docs-ethereum-06",
		include_str!("../fixtures/docs-ethereum-06.json"),
	);
}
