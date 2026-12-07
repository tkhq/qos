//! authentication otp migration guide policy.
//!
//! Source: https://docs.turnkey.com/features/authentication/otp-migration-guide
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
pub struct ActivityKind(pub String);

#[derive(
	BorshDeserialize, BorshSerialize, Deserialize, PartialEq, PartialOrd,
)]
pub struct Activity {
	pub kind: ActivityKind,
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
				user.id == UserId("example_your_api_user_id".into())
			}) && [
				&ActivityKind("INIT_OTP".into()),
				&ActivityKind("VERIFY_OTP".into()),
				&ActivityKind("OTP_LOGIN".into()),
				&ActivityKind("CREATE_SUB_ORGANIZATION".into()),
			]
			.into_iter()
			.try_any(|expected| Some(expected == &self.activity.kind))?,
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
        Some(_) => Decision::Deny("docs-authentication-otp-migration-guide-01: policy refused the request".into()),
        None => Decision::Deny("docs-authentication-otp-migration-guide-01: required input is absent or invalid".into()),
    }
}

#[cfg(test)]
#[path = "support/mod.rs"]
mod support;

#[test]
fn decisions() {
	support::check::<Request>(
		evaluate,
		"docs-authentication-otp-migration-guide-01",
		include_str!(
			"../fixtures/docs-authentication-otp-migration-guide-01.json"
		),
	);
}
