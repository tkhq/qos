//! Signing and encryption domains for QOS and app key operations.
//!
//! QOS domains start with `qos/` and only this crate defines them. Apps
//! define their own domains, which start with `app/` and accept only app
//! keys:
//!
//! ```
//! use qos_key_set::{AppKeyId, domain::{AppEncryptionDomain, SigningDomain}};
//!
//! const RECEIPT: SigningDomain<AppKeyId> = SigningDomain::app("app/receipt/v1");
//! const REQUEST: AppEncryptionDomain = AppEncryptionDomain::new("app/request/v1");
//! ```
//!
//! A QOS domain does not accept an app key:
//!
//! ```compile_fail,E0308
//! # use qos_key_set::{AppSigningKeys, domain::MANIFEST_APPROVAL};
//! fn approve(app: &AppSigningKeys) {
//!     app.sign(MANIFEST_APPROVAL, b"manifest hash");
//! }
//! ```
//!
//! and an app domain cannot be made for a QOS role:
//!
//! ```compile_fail,E0599
//! # use qos_key_set::{OperatorKeyId, domain::SigningDomain};
//! const FORGED: SigningDomain<OperatorKeyId> =
//!     SigningDomain::app("app/manifest-approval/v1");
//! ```

use crate::{
	AppKeyId, EphemeralKeyId, ObjectType, OperatorKeyId, SigningKeyId,
	cbor::Value, key_id::QosSigningKeyId,
};
use std::{
	fmt::{self, Debug, Formatter},
	marker::PhantomData,
};

const fn starts_with(label: &[u8], prefix: &[u8]) -> bool {
	match (label.split_first(), prefix.split_first()) {
		(_, None) => true,
		(Some((a, label)), Some((b, prefix))) => {
			*a == *b && starts_with(label, prefix)
		}
		(None, Some(_)) => false,
	}
}

const fn assert_prefix(label: &str, prefix: &str) {
	assert!(
		label.len() > prefix.len()
			&& starts_with(label.as_bytes(), prefix.as_bytes()),
		"domain label lacks its role prefix"
	);
}

/// A signing domain restricted to keys with the given ID type.
#[derive(Clone, Copy)]
pub struct SigningDomain<Id: SigningKeyId> {
	label: &'static str,
	role: PhantomData<fn() -> Id>,
}

impl<Id: QosSigningKeyId> SigningDomain<Id> {
	const fn qos(label: &'static str) -> Self {
		assert_prefix(label, "qos/");
		Self { label, role: PhantomData }
	}
}

impl SigningDomain<AppKeyId> {
	/// An app signing domain. Define it in a `const` so a bad label fails
	/// the build.
	///
	/// # Panics
	///
	/// Panics unless `label` is `app/` followed by at least one byte.
	#[must_use]
	pub const fn app(label: &'static str) -> Self {
		assert_prefix(label, "app/");
		Self { label, role: PhantomData }
	}
}

impl<Id: SigningKeyId> SigningDomain<Id> {
	/// The domain label.
	#[must_use]
	pub const fn label(&self) -> &'static str {
		self.label
	}
}

impl<Id: SigningKeyId> Debug for SigningDomain<Id> {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("SigningDomain").field(&self.label).finish()
	}
}

/// The purpose of a one-time encryption target.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EncryptionDomain {
	label: &'static str,
}

impl Debug for EncryptionDomain {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("EncryptionDomain").field(&self.label).finish()
	}
}

pub(crate) fn domain_record(label: &'static str) -> Value<'static> {
	Value::record(ObjectType::Domain, [Value::Text(label)])
}

impl EncryptionDomain {
	const fn qos(label: &'static str) -> Self {
		assert_prefix(label, "qos/");
		Self { label }
	}

	pub(crate) fn from_label(label: &str) -> Option<Self> {
		[KEY_FORWARD, SHARE_POST]
			.into_iter()
			.find(|domain| domain.label() == label)
	}

	/// The domain label.
	#[must_use]
	pub const fn label(&self) -> &'static str {
		self.label
	}
}

/// The purpose of an encryption to a long-lived app encryption key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AppEncryptionDomain {
	label: &'static str,
}

impl AppEncryptionDomain {
	/// An app encryption domain. Define it in a `const` so a bad label fails
	/// the build.
	///
	/// # Panics
	///
	/// Panics unless `label` is `app/` followed by at least one byte.
	#[must_use]
	pub const fn new(label: &'static str) -> Self {
		assert_prefix(label, "app/");
		Self { label }
	}

	/// The domain label.
	#[must_use]
	pub const fn label(&self) -> &'static str {
		self.label
	}
}

impl Debug for AppEncryptionDomain {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("AppEncryptionDomain").field(&self.label).finish()
	}
}

/// Operator auth key signature on a manifest.
pub const MANIFEST_APPROVAL: SigningDomain<OperatorKeyId> =
	SigningDomain::qos("qos/manifest-approval/v1");
/// Operator auth key signature on a share-set approval at provisioning.
pub const SHARE_APPROVAL: SigningDomain<OperatorKeyId> =
	SigningDomain::qos("qos/share-approval/v1");
/// Encryption of a forwarded quorum seed to a one-time target.
pub const KEY_FORWARD: EncryptionDomain =
	EncryptionDomain::qos("qos/key-forward/v1");
/// Encryption of a posted share to a one-time target.
pub const SHARE_POST: EncryptionDomain =
	EncryptionDomain::qos("qos/share-post/v1");

/// Ephemeral auth key signature on a one-time encryption target.
pub(crate) const ENCRYPTION_TARGET: SigningDomain<EphemeralKeyId> =
	SigningDomain::qos("qos/encryption-target/v1");
