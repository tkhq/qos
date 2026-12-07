//! Synthetic solana predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies_test.go#L2363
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
pub struct SolanaTxSplTransfersItemTokenMint(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxSplTransfersItem {
	pub token_mint: SolanaTxSplTransfersItemTokenMint,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTx {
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
		Some(self.solana.tx.spl_transfers.iter().any(|spl_transfer| {
			spl_transfer.token_mint
				== SolanaTxSplTransfersItemTokenMint(
					"ADDRESS_TABLE_LOOKUP".into(),
				)
		}))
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
			Decision::Deny("mono-solana-057: policy refused the request".into())
		}
		None => Decision::Deny(
			"mono-solana-057: required input is absent or invalid".into(),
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
		"mono-solana-057",
		include_str!("../fixtures/mono-solana-057.json"),
	);
}
