//! The registry of typed CBOR objects: the value at label 0 of every map this
//! crate defines.

use crate::Error;

/// The type of a CBOR object. A type value names one object across every
/// format and never changes meaning.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
	/// Key record holding an AKP `COSE_Key`.
	PublicKey = 1,
	/// Key id: COSE key thumbprint.
	ThumbprintKeyId = 2,
	/// Key id: SHA-256 of a legacy 130-byte P-256 public key.
	P256LegacyKeyId = 3,
	/// Detached ML-DSA-87 `COSE_Sign1`.
	Signature = 5,
	/// Context label.
	Context = 6,
	/// ML-KEM-1024 HPKE base mode envelope.
	Envelope = 8,
	/// HPKE `info` input of an envelope.
	EnvelopeInfo = 9,
	/// One-time encryption target.
	Target = 10,
	/// A target and its signature.
	SignedTarget = 11,
	/// PCR commitment input.
	PcrCommitment = 14,
	/// Committed ephemeral key ids.
	EphemeralKeyIds = 15,
}

impl TryFrom<u64> for ObjectType {
	type Error = Error;

	fn try_from(value: u64) -> Result<Self, Error> {
		Ok(match value {
			1 => Self::PublicKey,
			2 => Self::ThumbprintKeyId,
			3 => Self::P256LegacyKeyId,
			5 => Self::Signature,
			6 => Self::Context,
			8 => Self::Envelope,
			9 => Self::EnvelopeInfo,
			10 => Self::Target,
			11 => Self::SignedTarget,
			14 => Self::PcrCommitment,
			15 => Self::EphemeralKeyIds,
			_ => return Err(Error::UnknownType(value)),
		})
	}
}
