//! Production MPC keyshares require two recovery operators.
//!
//! Source: https://docs.turnkey.com/solutions/key-management/mpc-keyshare-storage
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
pub struct SecretStaticPropertiesKind(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
#[serde(transparent)]
pub struct SecretStaticPropertiesEnvironment(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct SecretStaticProperties {
	pub kind: SecretStaticPropertiesKind,
	pub environment: SecretStaticPropertiesEnvironment,
}

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Secret {
	pub static_properties: SecretStaticProperties,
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
	pub approvers: Vec<Approver>,
	pub secret: Secret,
	pub activity: Activity,
}

impl Request {
	/// Evaluate the predicate against this example's typed input view.
	pub fn matches(&self) -> Option<bool> {
		Some(
			(self
				.approvers
				.iter()
				.filter(|u| {
					u.tags.contains(&TagId(
						"example_recovery_operator_tag_id".into(),
					))
				})
				.count() as u128)
				>= 2_u128 && self.secret.static_properties.kind
				== SecretStaticPropertiesKind("mpcKeyshare".into())
				&& self.secret.static_properties.environment
					== SecretStaticPropertiesEnvironment("production".into())
				&& self.activity.r#type
					== ActivityType("ACTIVITY_TYPE_EXPORT_SECRETS".into()),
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
        Some(_) => Decision::Deny("docs-key-management-mpc-keyshare-storage-01: policy refused the request".into()),
        None => Decision::Deny("docs-key-management-mpc-keyshare-storage-01: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-key-management-mpc-keyshare-storage-01",
		include_str!(
			"../fixtures/docs-key-management-mpc-keyshare-storage-01.json"
		),
	);
}
