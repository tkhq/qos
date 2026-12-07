//! Synthetic activity predicate.
//!
//! Source: https://github.com/tkhq/mono/blob/604f2c230015d9b96cae3a32078a39dd1ba91e92/src/go/e2e/public/policies_test.go#L170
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
pub struct Resource(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct ActivityParamsPolicyId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct ActivityParams {
	pub policy_id: ActivityParamsPolicyId,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub resource: Resource,
	pub params: ActivityParams,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Request {
	pub activity: Activity,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			self.activity.resource == Resource("POLICY".into())
				&& [
					&ActivityParamsPolicyId("example_a".into()),
					&ActivityParamsPolicyId("example_b".into()),
					&ActivityParamsPolicyId("example_c".into()),
				]
				.into_iter()
				.try_any(|expected| {
					Some(expected == &self.activity.params.policy_id)
				})?,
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
			"mono-activity-059: policy refused the request".into(),
		),
		None => Decision::Deny(
			"mono-activity-059: required input is absent or invalid".into(),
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
		"mono-activity-059",
		include_str!("../fixtures/mono-activity-059.json"),
	);
}
