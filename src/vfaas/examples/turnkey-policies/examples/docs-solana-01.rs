//! Allow bounded V1 SOL transfers.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/solana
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
pub struct UserId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Approver {
	pub id: UserId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct WalletId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Wallet {
	pub id: WalletId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxVersion(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxInstructionsItem(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxProgramKeysItem(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxTransfersItemFrom(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxTransfersItemTo(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxTransfersItemAmount(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTxTransfersItem {
	pub r#from: SolanaTxTransfersItemFrom,
	pub to: SolanaTxTransfersItemTo,
	pub amount: SolanaTxTransfersItemAmount,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxPriorityFeeLamports(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxComputeUnitLimit(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxLoadedAccountsDataSizeLimit(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SolanaTxHeapSize(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SolanaTx {
	pub version: SolanaTxVersion,
	pub instructions: Vec<SolanaTxInstructionsItem>,
	pub program_keys: Vec<SolanaTxProgramKeysItem>,
	pub transfers: Vec<SolanaTxTransfersItem>,
	pub priority_fee_lamports: SolanaTxPriorityFeeLamports,
	pub compute_unit_limit: SolanaTxComputeUnitLimit,
	pub loaded_accounts_data_size_limit: SolanaTxLoadedAccountsDataSizeLimit,
	pub heap_size: SolanaTxHeapSize,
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
	pub approvers: Vec<Approver>,
	pub wallet: Wallet,
	pub solana: Solana,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.approvers
				.iter()
				.any(|user| user.id == UserId("example_user_id".into()))
				&& self.wallet.id == WalletId("example_wallet_id".into())
				&& self.solana.tx.version == SolanaTxVersion("V1".into())
				&& (self.solana.tx.instructions.len() as u128) == 1_u128
				&& self.solana.tx.program_keys.iter().all(|p| {
					(*p) == SolanaTxProgramKeysItem(
						"11111111111111111111111111111111".into(),
					)
				}) && (self.solana.tx.transfers.len() as u128) == 1_u128
				&& self.solana.tx.transfers.iter().all(|t| {
					t.r#from
						== SolanaTxTransfersItemFrom(
							"GFDGubVzG48kVpnhjUbwuBGkv3TiG5jTQ8ncVMHF7yCS"
								.into(),
						) && t.to
						== SolanaTxTransfersItemTo(
							"9s8wxeQDDY9uF98LK4odNKM913LJTny6BGD8caRM8X4q"
								.into(),
						) && t.amount > SolanaTxTransfersItemAmount(0)
						&& t.amount <= SolanaTxTransfersItemAmount(10000000)
				}) && self.solana.tx.priority_fee_lamports
				<= SolanaTxPriorityFeeLamports(1000)
				&& self.solana.tx.compute_unit_limit
					> SolanaTxComputeUnitLimit(0)
				&& self.solana.tx.compute_unit_limit
					<= SolanaTxComputeUnitLimit(200000)
				&& self.solana.tx.loaded_accounts_data_size_limit
					> SolanaTxLoadedAccountsDataSizeLimit(0)
				&& self.solana.tx.loaded_accounts_data_size_limit
					<= SolanaTxLoadedAccountsDataSizeLimit(67108864)
				&& self.solana.tx.heap_size == SolanaTxHeapSize(32768),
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
			Decision::Deny("docs-solana-01: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-solana-01: required input is absent or invalid".into(),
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
		"docs-solana-01",
		include_str!("../fixtures/docs-solana-01.json"),
	);
}
