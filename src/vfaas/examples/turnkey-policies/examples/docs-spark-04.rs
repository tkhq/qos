//! Allow FROST signing for approved Spark leaves.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/spark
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
pub struct ActivityType(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsSignWith(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsSignaturesItemDerivationType(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsSignaturesItemDerivationSigningLeafLeafId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParamsSignaturesItemDerivationSigningLeaf {
	pub leaf_id: ActivityParamsSignaturesItemDerivationSigningLeafLeafId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParamsSignaturesItemDerivation {
	pub r#type: ActivityParamsSignaturesItemDerivationType,
	pub signing_leaf: ActivityParamsSignaturesItemDerivationSigningLeaf,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParamsSignaturesItem {
	pub derivation: ActivityParamsSignaturesItemDerivation,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParams {
	pub sign_with: ActivityParamsSignWith,
	pub signatures: Vec<ActivityParamsSignaturesItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub r#type: ActivityType,
	pub params: ActivityParams,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub approvers: Vec<Approver>,
	pub activity: Activity,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(self.approvers.iter().any(|user| user.id == UserId("example_delegated_user_id".into())) && self.activity.r#type == ActivityType("ACTIVITY_TYPE_SPARK_SIGN_FROST".into()) && self.activity.params.sign_with.0.eq_ignore_ascii_case(&ActivityParamsSignWith("0x3128927d66513dd9f77b2e1b52f3b147d7803e5f".into()).0) && (self.activity.params.signatures.len() as u128) > 0_u128 && self.activity.params.signatures.iter().try_all(|sig| Some(sig.derivation.r#type == ActivityParamsSignaturesItemDerivationType("signing_leaf".into()) && [&ActivityParamsSignaturesItemDerivationSigningLeafLeafId("example_leaf_id_1".into()), &ActivityParamsSignaturesItemDerivationSigningLeafLeafId("example_leaf_id_2".into())].into_iter().try_any(|expected| Some(expected == &sig.derivation.signing_leaf.leaf_id))?))?)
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
			Decision::Deny("docs-spark-04: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-spark-04: required input is absent or invalid".into(),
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
		"docs-spark-04",
		include_str!("../fixtures/docs-spark-04.json"),
	);
}
