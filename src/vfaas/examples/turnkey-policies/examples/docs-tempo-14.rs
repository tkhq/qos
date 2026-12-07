//! Allow ERC-20 transfer to relay address only.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/tempo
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
pub struct WalletAccountAddress(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct WalletAccount {
	pub address: WalletAccountAddress,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct TempoTxCallsItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct TempoTxCallsItemInput(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TempoTxCallsItem {
	pub to: TempoTxCallsItemTo,
	pub input: TempoTxCallsItemInput,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct TempoTx {
	pub calls: Vec<TempoTxCallsItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Tempo {
	pub tx: TempoTx,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub wallet_account: WalletAccount,
	pub tempo: Tempo,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.wallet_account.address.0.eq_ignore_ascii_case(
				&WalletAccountAddress(
					"0xf6c33dd0ac70325adc678023b2a31d0d16aacf76".into(),
				)
				.0,
			) && (*self.tempo.tx.calls.get(0)?).to.0.eq_ignore_ascii_case(
				&TempoTxCallsItemTo(
					"0x8e373b51747b02f345bb84a9aeb9dd48428aa82e".into(),
				)
				.0,
			) && TempoTxCallsItemInput(
				(*self.tempo.tx.calls.get(0)?).input.0.get(34..74)?.into(),
			) == TempoTxCallsItemInput(
				"<RECIPIENT_ADDRESS_NO_0x_PREFIX>abcdefab".into(),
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
			Decision::Deny("docs-tempo-14: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-tempo-14: required input is absent or invalid".into(),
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
		"docs-tempo-14",
		include_str!("../fixtures/docs-tempo-14.json"),
	);
}
