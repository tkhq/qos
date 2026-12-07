//! Allow Spark Lightning receives with approved operators.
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
pub struct ActivityParamsLightningReceiveThreshold(pub u128);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsLightningReceiveOperatorRecipientsItemOperatorId(
	pub String,
);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsLightningReceiveOperatorRecipientsItemEncryptionPublicKey(
	pub String,
);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParamsLightningReceiveOperatorRecipientsItem {
	pub operator_id:
		ActivityParamsLightningReceiveOperatorRecipientsItemOperatorId,
	pub encryption_public_key:
		ActivityParamsLightningReceiveOperatorRecipientsItemEncryptionPublicKey,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParamsLightningReceive {
	pub threshold: ActivityParamsLightningReceiveThreshold,
	pub operator_recipients:
		Vec<ActivityParamsLightningReceiveOperatorRecipientsItem>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParams {
	pub sign_with: ActivityParamsSignWith,
	pub lightning_receive: ActivityParamsLightningReceive,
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
		Some(self.approvers.iter().any(|user| user.id == UserId("example_delegated_user_id".into())) && self.activity.r#type == ActivityType("ACTIVITY_TYPE_SPARK_PREPARE_LIGHTNING_RECEIVE".into()) && self.activity.params.sign_with.0.eq_ignore_ascii_case(&ActivityParamsSignWith("0x3128927d66513dd9f77b2e1b52f3b147d7803e5f".into()).0) && self.activity.params.lightning_receive.threshold == ActivityParamsLightningReceiveThreshold(2) && (self.activity.params.lightning_receive.operator_recipients.len() as u128) == 2_u128 && self.activity.params.lightning_receive.operator_recipients.iter().all(|recipient| recipient.operator_id == ActivityParamsLightningReceiveOperatorRecipientsItemOperatorId("example_operator_id_1".into()) && recipient.encryption_public_key == ActivityParamsLightningReceiveOperatorRecipientsItemEncryptionPublicKey("example_operator_encryption_public_key_1".into()) || recipient.operator_id == ActivityParamsLightningReceiveOperatorRecipientsItemOperatorId("example_operator_id_2".into()) && recipient.encryption_public_key == ActivityParamsLightningReceiveOperatorRecipientsItemEncryptionPublicKey("example_operator_encryption_public_key_2".into())))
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
			Decision::Deny("docs-spark-07: policy refused the request".into())
		}
		None => Decision::Deny(
			"docs-spark-07: required input is absent or invalid".into(),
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
		"docs-spark-07",
		include_str!("../fixtures/docs-spark-07.json"),
	);
}
