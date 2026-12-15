//! Signing and encryption domains for QOS key operations.

use crate::{
	EphemeralKeyId, ObjectType, OperatorKeyId, QuorumKeyId, SigningKeyId,
	cbor::Value,
};
use std::{fmt, marker::PhantomData};

const fn assert_qos_prefix(label: &str) {
	assert!(
		matches!(label.as_bytes(), [b'q', b'o', b's', b'/', ..]),
		"QOS domain labels must start with qos/"
	);
}

/// A signing domain restricted to keys with the given ID type.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SigningDomain<Id: SigningKeyId> {
	label: &'static str,
	role: PhantomData<fn() -> Id>,
}

/// The purpose of a one-time encryption target.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EncryptionDomain {
	label: &'static str,
}

impl fmt::Debug for EncryptionDomain {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("EncryptionDomain").field(&self.label).finish()
	}
}

impl<Id: SigningKeyId> SigningDomain<Id> {
	const fn qos(label: &'static str) -> Self {
		assert_qos_prefix(label);
		Self { label, role: PhantomData }
	}

	pub(crate) fn record(self) -> Value<'static> {
		Value::record(ObjectType::Domain, [Value::Text(self.label)])
	}

	/// The domain label.
	#[must_use]
	pub const fn label(&self) -> &'static str {
		self.label
	}
}

impl<Id: SigningKeyId> fmt::Debug for SigningDomain<Id> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("SigningDomain").field(&self.label).finish()
	}
}

impl EncryptionDomain {
	const fn qos(label: &'static str) -> Self {
		assert_qos_prefix(label);
		Self { label }
	}

	pub(crate) fn from_label(label: &str) -> Option<Self> {
		[KEY_FORWARD, SHARE_POST]
			.into_iter()
			.find(|domain| domain.label() == label)
	}

	pub(crate) fn record(self) -> Value<'static> {
		Value::record(ObjectType::Domain, [Value::Text(self.label)])
	}

	/// The domain label.
	#[must_use]
	pub const fn label(&self) -> &'static str {
		self.label
	}
}

/// Operator auth key signature on a manifest.
pub const MANIFEST_APPROVAL: SigningDomain<OperatorKeyId> =
	SigningDomain::qos("qos/manifest-approval/v1");
/// Operator auth key signature on a share-set approval at provisioning.
pub const SHARE_APPROVAL: SigningDomain<OperatorKeyId> =
	SigningDomain::qos("qos/share-approval/v1");
/// Quorum key signature on a key-forward envelope.
pub const KEY_FORWARD_AUTH: SigningDomain<QuorumKeyId> =
	SigningDomain::qos("qos/key-forward-auth/v1");
/// Encryption of a forwarded quorum seed to a one-time target.
pub const KEY_FORWARD: EncryptionDomain =
	EncryptionDomain::qos("qos/key-forward/v1");
/// Encryption of a posted share to a one-time target.
pub const SHARE_POST: EncryptionDomain =
	EncryptionDomain::qos("qos/share-post/v1");

/// Ephemeral auth key signature on a one-time encryption target.
pub(crate) const ENCRYPTION_TARGET: SigningDomain<EphemeralKeyId> =
	SigningDomain::qos("qos/encryption-target/v1");
