//! Key roles. Each role is a marker type with no values, used
//! only as a type parameter, as in `VerifyingKey<Quorum>`.

use crate::key_id::{EphemeralKeyId, OperatorKeyId, QuorumKeyId, TypedKeyId};

mod sealed {
	pub trait Sealed {}
}

/// The quorum key: signs every QOS and app context.
pub enum Quorum {}
/// The per-boot ephemeral auth key: signs one-time encryption targets.
pub enum Ephemeral {}
/// An operator auth key: signs approvals.
pub enum Operator {}

impl sealed::Sealed for Quorum {}
impl sealed::Sealed for Ephemeral {}
impl sealed::Sealed for Operator {}

/// A role whose key signs.
pub trait SigningRole: sealed::Sealed {
	/// The key id type of this role.
	type Id: TypedKeyId;
}

impl SigningRole for Quorum {
	type Id = QuorumKeyId;
}
impl SigningRole for Ephemeral {
	type Id = EphemeralKeyId;
}
impl SigningRole for Operator {
	type Id = OperatorKeyId;
}
