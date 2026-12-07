//! Allow USDC token permissions below 100 USDC.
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
pub struct EthEip712DomainName(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712Domain {
	pub name: EthEip712DomainName,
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
pub struct EthEip712MessagePermittedItemToken(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip712MessagePermittedItemAmount(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712MessagePermittedItem {
	pub token: EthEip712MessagePermittedItemToken,
	pub amount: EthEip712MessagePermittedItemAmount,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip712Message {
	pub permitted: Vec<EthEip712MessagePermittedItem>,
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
#[serde(transparent)]
pub struct ActivityType(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub r#type: ActivityType,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub eth: Eth,
	pub activity: Activity,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.eth.eip_712.domain.name
				== EthEip712DomainName("Permit2".into())
				&& self.eth.eip_712.primary_type
					== EthEip712PrimaryType("PermitBatchTransferFrom".into())
				&& self.eth.eip_712.message.permitted.iter().any(|p| {
					p.token.0.eq_ignore_ascii_case(
						&EthEip712MessagePermittedItemToken(
							"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".into(),
						)
						.0,
					) && p.amount
						< EthEip712MessagePermittedItemAmount(100000000)
				}) && self.activity.r#type
				== ActivityType("ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2".into()),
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
			"docs-ethereum-14: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-ethereum-14: required input is absent or invalid".into(),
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
		"docs-ethereum-14",
		include_str!("../fixtures/docs-ethereum-14.json"),
	);
}
