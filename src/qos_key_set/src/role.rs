//! Key roles. Each role is a marker type with no values, used
//! only as a type parameter, as in `VerifyingKey<Quorum>`.

use crate::key_id::{EphemeralKeyId, OperatorKeyId, QuorumKeyId, TypedKeyId};

mod sealed {
	pub trait Role {}
}

/// The quorum key: signs every QOS and app context.
pub enum Quorum {}
/// The per-boot ephemeral auth key: signs one-time encryption targets.
pub enum Ephemeral {}
/// A one-time encryption target: receives one share post or key forward.
pub enum Target {}
/// An operator auth key: signs approvals and one-time encryption targets.
pub enum Operator {}

impl sealed::Role for Quorum {}
impl sealed::Role for Ephemeral {}
impl sealed::Role for Target {}
impl sealed::Role for Operator {}

/// A role whose key signs.
pub trait SigningRole: sealed::Role {
	/// The key id type of this role.
	type Id: TypedKeyId;
}

/// A role whose key receives encrypted data.
pub trait EncryptionRole: sealed::Role {}

/// A role whose key signs one-time encryption targets.
pub trait TargetSigner: SigningRole {}

impl SigningRole for Quorum {
	type Id = QuorumKeyId;
}
impl SigningRole for Ephemeral {
	type Id = EphemeralKeyId;
}
impl SigningRole for Operator {
	type Id = OperatorKeyId;
}
impl EncryptionRole for Target {}
impl TargetSigner for Ephemeral {}
impl TargetSigner for Operator {}
