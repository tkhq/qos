//! Typed contexts and the QOS registry. A context
//! names the role whose key it needs, so a payload of one role never meets
//! another role's key.

use crate::{
	Error,
	role::{
		EncryptionRole, Operator, Quorum, SigningRole, Target, TargetSigner,
	},
};
use std::{fmt, marker::PhantomData};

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
	!label.is_empty()
}

const fn is_qos(label: &str) -> bool {
	matches!(label.as_bytes(), [b'q', b'o', b's', b'/', ..])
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
	/// Returns [`Error::AppLabel`] for an empty label, a label with a
	/// character outside `a-z`, `0-9`, `.`, `/`, `-`, `_`, or one under
	/// `qos/`.
	pub const fn app(label: &'static str) -> Result<Self, Error> {
		if is_label(label) && !is_qos(label) {
			Ok(Self { label, role: PhantomData })
		} else {
			Err(Error::AppLabel)
		}
	}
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
/// Share-set member signature binding a posted share envelope to the
/// manifest and the one-time target it was encrypted to.
pub const SHARE_POST_AUTH: SignContext<Operator> =
	SignContext::qos("qos/share-post-auth/v1");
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

/// Ephemeral or operator auth key signature on a one-time encryption target.
pub(crate) const fn encryption_target<R: TargetSigner>() -> SignContext<R> {
	SignContext::qos(ENCRYPTION_TARGET)
}

const fn is_qos_label(label: &str) -> bool {
	is_label(label) && is_qos(label)
}

const _: () = assert!(
	is_qos_label(MANIFEST_APPROVAL.label)
		&& is_qos_label(SHARE_POST_AUTH.label)
		&& is_qos_label(KEY_FORWARD_AUTH.label)
		&& is_qos_label(KEY_FORWARD.label)
		&& is_qos_label(SHARE_POST.label)
		&& is_qos_label(ENCRYPTION_TARGET),
	"QOS labels use a-z 0-9 . / - _ and start with qos/"
);
