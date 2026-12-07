//! Synthetic ethereum predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies/eip712/eip712_test.go#L423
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
pub struct EthEip712DomainName(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip712DomainChainId(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712Domain {
	pub name: EthEip712DomainName,
	pub chain_id: EthEip712DomainChainId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip712PrimaryType(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip712MessageCallsItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712MessageCallsItem {
	pub to: EthEip712MessageCallsItemTo,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712Message {
	pub calls: Vec<EthEip712MessageCallsItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712 {
	pub domain: EthEip712Domain,
	pub primary_type: EthEip712PrimaryType,
	pub message: EthEip712Message,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Eth {
	pub eip_712: EthEip712,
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
			self.eth.eip_712.domain.name
				== EthEip712DomainName("example_a".into())
				&& self.eth.eip_712.domain.chain_id
					== EthEip712DomainChainId(4)
				&& self.eth.eip_712.primary_type
					== EthEip712PrimaryType("example_b".into())
				&& (*self.eth.eip_712.message.calls.get(3)?)
					.to
					.0
					.eq_ignore_ascii_case(
						&EthEip712MessageCallsItemTo("example_c".into()).0,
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
			"mono-ethereum-052: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-ethereum-052: required input is absent or invalid".into(),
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
		"mono-ethereum-052",
		include_str!("../fixtures/mono-ethereum-052.json"),
	);
}
