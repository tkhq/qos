//! Require 1 security + 2 ops approvers for policy changes.
//!
//! Source: https://docs.turnkey.com/features/policies/examples/access-control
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
pub struct TagId(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Approver {
	pub tags: Vec<TagId>,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct Resource(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct Action(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub resource: Resource,
	pub action: Action,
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
			self.approvers.iter().any(|user| {
				user.tags.contains(&TagId("example_security_tag_id".into()))
					|| user.tags.contains(&TagId("example_ops_tag_id".into()))
			}) && (self
				.approvers
				.iter()
				.filter(|user| {
					user.tags.contains(&TagId("example_security_tag_id".into()))
				})
				.count() as u128)
				>= 1_u128 && (self
				.approvers
				.iter()
				.filter(|user| {
					user.tags.contains(&TagId("example_ops_tag_id".into()))
				})
				.count() as u128)
				>= 2_u128 && self.activity.resource == Resource("POLICY".into())
				&& (self.activity.action == Action("CREATE".into())
					|| self.activity.action == Action("UPDATE".into())
					|| self.activity.action == Action("DELETE".into())),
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
			"docs-access-control-04: policy refused the request".into(),
		),
		None => Decision::Deny(
			"docs-access-control-04: required input is absent or invalid"
				.into(),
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
		"docs-access-control-04",
		include_str!("../fixtures/docs-access-control-04.json"),
	);
}
