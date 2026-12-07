//! Allow signing of EIP-7702 Authorizations.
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
pub struct EthEip7702AuthorizationAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip7702AuthorizationChainId(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct EthEip7702AuthorizationNonce(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct EthEip7702Authorization {
	pub address: EthEip7702AuthorizationAddress,
	pub chain_id: EthEip7702AuthorizationChainId,
	pub nonce: EthEip7702AuthorizationNonce,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Eth {
	pub eip_7702_authorization: EthEip7702Authorization,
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
			self.eth.eip_7702_authorization.address.0.eq_ignore_ascii_case(
				&EthEip7702AuthorizationAddress(
					"0x19dbf7b7fc66eccb9ddbe53345b6d28f9523488b".into(),
				)
				.0,
			) && self.eth.eip_7702_authorization.chain_id
				== EthEip7702AuthorizationChainId(31337)
				&& self.eth.eip_7702_authorization.nonce
					== EthEip7702AuthorizationNonce(17)
				&& self.activity.r#type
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
			"docs-ethereum-18: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-ethereum-18: required input is absent or invalid".into(),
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
		"docs-ethereum-18",
		include_str!("../fixtures/docs-ethereum-18.json"),
	);
}
