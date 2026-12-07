//! Allow agent to self-delete.
//!
//! Source: https://docs.turnkey.com/features/policies/delegated-access/agentic-wallets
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
pub struct ActivityParamsUserIdsItem(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParams {
	pub user_ids: Vec<ActivityParamsUserIdsItem>,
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
		Some(
			self.approvers
				.iter()
				.any(|user| user.id == UserId("example_agent_id".into()))
				&& self.activity.r#type
					== ActivityType("ACTIVITY_TYPE_DELETE_USERS".into())
				&& (self.activity.params.user_ids.len() as u128) == 1_u128
				&& self.activity.params.user_ids.contains(
					&ActivityParamsUserIdsItem("example_agent_id".into()),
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
        Some(_) => Decision::Deny("docs-delegated-access-agentic-wallets-02: policy refused the request".into()),
        None => Decision::Deny("docs-delegated-access-agentic-wallets-02: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-delegated-access-agentic-wallets-02",
		include_str!(
			"../fixtures/docs-delegated-access-agentic-wallets-02.json"
		),
	);
}
