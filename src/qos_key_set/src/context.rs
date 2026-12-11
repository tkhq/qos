//! Typed contexts and the QOS registry. A context
//! names the role whose key it needs, so a payload of one role never meets
//! another role's key.

use crate::{
	ObjectType,
	cbor::Value,
	role::{
		EncryptionRole, Operator, Quorum, SigningRole, Target, TargetSigner,
	},
};
use std::{fmt, marker::PhantomData};

const MAX_LABEL_LEN: usize = 64;

const fn is_label(label: &str) -> bool {
	let mut rest = label.as_bytes();
	while let [b, tail @ ..] = rest {
		if !(b.is_ascii_lowercase()
			|| b.is_ascii_digit()
			|| matches!(b, b'.' | b'/' | b'-' | b'_'))
		{
			return false;
		}
		rest = tail;
	}
	!label.is_empty() && label.len() <= MAX_LABEL_LEN
}

/// A signing context of role `R`.
pub struct SignContext<R: SigningRole> {
	label: &'static str,
	role: PhantomData<fn() -> R>,
}

/// An encryption context of role `R`.
pub struct EncryptContext<R: EncryptionRole> {
	label: &'static str,
	role: PhantomData<fn() -> R>,
}

impl SignContext<Quorum> {
	/// An app context.
	///
	/// # Errors
	///
	/// Returns [`ContextError`] for a label that is empty, longer than 64
	/// characters, has a character outside `a-z`, `0-9`, `.`, `/`, `-`,
	/// `_`, or starts with `qos/`.
	pub const fn app(label: &'static str) -> Result<Self, ContextError> {
		if is_label(label)
			&& !matches!(label.as_bytes(), [b'q', b'o', b's', b'/', ..])
		{
			Ok(Self::qos(label))
		} else {
			Err(ContextError)
		}
	}
}

/// An app context label is empty, longer than 64 characters, uses a
/// character outside `a-z`, `0-9`, `.`, `/`, `-`, `_`, or starts with
/// `qos/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
	"app context label is empty, longer than 64 characters, uses a character outside a-z 0-9 . / - _ or starts with qos/"
)]
pub struct ContextError;

/// Declare an app context:
/// `const RESULT: SignContext<Quorum> = qos_key_set::app_context!("example.com/result/v1");`.
/// A label that [`SignContext::app`] refuses fails the build, never the run.
#[macro_export]
macro_rules! app_context {
	($label:expr) => {
		const {
			match $crate::context::SignContext::app($label) {
				Ok(ctx) => ctx,
				Err(_) => {
					panic!("app context label is refused by SignContext::app")
				}
			}
		}
	};
}

macro_rules! context_traits {
	($name:ident, $bound:ident) => {
		impl<R: $bound> $name<R> {
			const fn qos(label: &'static str) -> Self {
				Self { label, role: PhantomData }
			}

			/// The context label.
			#[must_use]
			pub const fn label(&self) -> &'static str {
				self.label
			}
		}
		impl<R: $bound> Clone for $name<R> {
			fn clone(&self) -> Self {
				*self
			}
		}
		impl<R: $bound> Copy for $name<R> {}
		impl<R: $bound> PartialEq for $name<R> {
			fn eq(&self, other: &Self) -> bool {
				self.label == other.label
			}
		}
		impl<R: $bound> Eq for $name<R> {}
		impl<R: $bound> fmt::Debug for $name<R> {
			fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.debug_tuple(stringify!($name)).field(&self.label).finish()
			}
		}
	};
}

context_traits!(SignContext, SigningRole);
context_traits!(EncryptContext, EncryptionRole);

/// Operator auth key signature on a manifest.
pub const MANIFEST_APPROVAL: SignContext<Operator> =
	SignContext::qos("qos/manifest-approval/v1");
/// Operator auth key signature on a share-set approval at provisioning.
pub const SHARE_APPROVAL: SignContext<Operator> =
	SignContext::qos("qos/share-approval/v1");
/// Quorum key signature on a key-forward envelope.
pub const KEY_FORWARD_AUTH: SignContext<Quorum> =
	SignContext::qos("qos/key-forward-auth/v1");
/// Encryption of a forwarded quorum seed to a one-time target.
pub const KEY_FORWARD: EncryptContext<Target> =
	EncryptContext::qos("qos/key-forward/v1");
/// Encryption of a posted share to a one-time target.
pub const SHARE_POST: EncryptContext<Target> =
	EncryptContext::qos("qos/share-post/v1");

pub(crate) fn target_context(label: &str) -> Option<EncryptContext<Target>> {
	[KEY_FORWARD, SHARE_POST].into_iter().find(|ctx| ctx.label() == label)
}

const ENCRYPTION_TARGET: &str = "qos/encryption-target/v1";

pub(crate) const fn encryption_target<R: TargetSigner>() -> SignContext<R> {
	SignContext::qos(ENCRYPTION_TARGET)
}

pub(crate) fn record(label: &str) -> Value<'_> {
	Value::record(ObjectType::Context, [Value::Text(label)])
}
