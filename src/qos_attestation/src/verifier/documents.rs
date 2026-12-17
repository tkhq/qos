use std::sync::Arc;

use borsh::{BorshDeserialize, BorshSerialize};
use qos_core::protocol::services::boot::{
	VersionedManifest, VersionedManifestEnvelope,
};
use qos_crypto::sha_256;
use qos_nsm::nitro;
use serde::{Serialize, de::DeserializeOwned};

use super::{
	ManifestHash, Signature,
	VerificationError::{self, MalformedInput},
};

/// An unverified Nitro attestation, preserving the exact signed document.
#[derive(Clone)]
pub struct Attestation {
	pub(super) cose_sign1: Arc<[u8]>,
	pub(super) claimed_timestamp_ms: u64,
}

impl Attestation {
	/// Read a Nitro COSE Sign1 document.
	///
	/// # Errors
	/// Fails if the document cannot be decoded.
	pub fn from_nitro_document(
		cose_sign1: &[u8],
	) -> Result<Self, VerificationError> {
		let doc = nitro::unsafe_attestation_doc_from_der(cose_sign1)
			.map_err(|_| MalformedInput("Nitro document"))?;
		Ok(Self {
			cose_sign1: cose_sign1.into(),
			claimed_timestamp_ms: doc.timestamp,
		})
	}
}

/// A proposed boot manifest. Its schema determines how QOS hashes it.
#[derive(Clone)]
pub struct Manifest {
	pub(super) content: Arc<VersionedManifest>,
	pub(super) hash: ManifestHash,
}

impl Manifest {
	/// Read a QOS manifest encoded as Borsh or JSON.
	///
	/// # Errors
	/// Fails for malformed or ambiguous manifests.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, VerificationError> {
		let manifest = VersionedManifest::try_from_slice_compat(bytes)
			.map_err(|_| MalformedInput("manifest"))?;
		Self::new(manifest)
	}

	/// Read the manifest in a QOS envelope. Its manifest-set approvals
	/// must be consistent with the enclosed policy. They confer no trust.
	///
	/// # Errors
	/// Fails on malformed or ambiguous input or invalid manifest-set approvals.
	pub fn from_envelope_bytes(
		bytes: &[u8],
	) -> Result<Self, VerificationError> {
		let envelope = VersionedManifestEnvelope::try_from_slice_compat(bytes)
			.map_err(|_| MalformedInput("manifest envelope"))?;
		envelope
			.check_approvals()
			.map_err(|_| MalformedInput("manifest approvals"))?;
		Self::new(envelope.manifest())
	}

	fn new(content: VersionedManifest) -> Result<Self, VerificationError> {
		// For schemas that hash untagged Borsh, check that exact preimage
		// for ambiguity even when the input is JSON.
		let hash = match &content {
			VersionedManifest::V0(_) | VersionedManifest::V1(_) => {
				let bytes = borsh::to_vec(&content)
					.map_err(|_| MalformedInput("manifest"))?;
				VersionedManifest::try_from_slice(&bytes)
					.map_err(|_| MalformedInput("ambiguous manifest"))?;
				sha_256(&bytes)
			}
			VersionedManifest::V2(_) => content.manifest_hash(),
			_ => return Err(MalformedInput("unsupported manifest version")),
		};
		Ok(Self { content: Arc::new(content), hash: ManifestHash(hash) })
	}
}

/// A proposed quorum-key signature over the app's prefix and Nitro document.
#[derive(Clone)]
pub struct QuorumKeyEndorsement(pub(super) Signature);

impl QuorumKeyEndorsement {
	/// Supply the quorum key's P-256 ECDSA signature over
	/// `ENDORSEMENT_MESSAGE_PREFIX || original COSE bytes`, using the
	/// prefix from [`super::EndorsesOwnAttestations`].
	#[must_use]
	pub fn from_prefixed_signature(signature: Signature) -> Self {
		Self(signature)
	}
}

/// Bytes signed exactly as supplied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactBytes(Vec<u8>);

impl ExactBytes {
	/// Borrow the signed bytes.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}

	/// Take the signed bytes.
	#[must_use]
	pub fn into_vec(self) -> Vec<u8> {
		self.0
	}
}

/// The complete input whose SHA-256 digest was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha256Input(Vec<u8>);

impl Sha256Input {
	/// Borrow the digest preimage, including any domain prefix.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}

	/// Take the digest preimage.
	#[must_use]
	pub fn into_vec(self) -> Vec<u8> {
		self.0
	}
}

/// Unverified payload and signature. The proof determines the signer.
///
/// Use plain data and deterministic codecs. The signer and verifier must
/// agree on the message schema and purpose. Borsh carries no type names.
#[derive(Clone)]
pub struct PayloadWithSignature<Payload> {
	encoding: Arc<[u8]>,
	digest: Option<[u8; 32]>,
	pub(super) signature: Signature,
	// Only the format constructors choose this decoder. Reconstruct each
	// result from immutable input, never from a caller's Clone implementation.
	decode: fn(&[u8]) -> Result<Payload, VerificationError>,
}

impl<T> PayloadWithSignature<T> {
	pub(super) fn message(&self) -> &[u8] {
		match &self.digest {
			Some(hash) => hash,
			None => &self.encoding,
		}
	}

	pub(super) fn payload(&self) -> Result<T, VerificationError> {
		(self.decode)(&self.encoding)
	}
}

fn json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, VerificationError> {
	qos_json::from_slice(bytes).map_err(|_| MalformedInput("QOS JSON payload"))
}

impl<T: Serialize + DeserializeOwned> PayloadWithSignature<T> {
	/// Verify against the canonical QOS JSON encoding of this value.
	///
	/// # Errors
	/// Fails if the value cannot round-trip through QOS JSON.
	pub fn from_qos_json_value(
		value: &T,
		signature: Signature,
	) -> Result<Self, VerificationError> {
		let encoding = qos_json::to_vec(value)
			.map_err(|_| MalformedInput("QOS JSON payload"))?;
		json::<T>(&encoding)?;
		Ok(Self {
			encoding: encoding.into(),
			digest: None,
			signature,
			decode: json,
		})
	}

	/// Decode as `T` and verify against its canonical QOS JSON encoding.
	/// Use [`Self::from_exact_bytes`](PayloadWithSignature::from_exact_bytes)
	/// when the original wire bytes were signed.
	///
	/// # Errors
	/// Fails on invalid JSON or a value that cannot round-trip.
	pub fn from_qos_json_bytes(
		bytes: &[u8],
		signature: Signature,
	) -> Result<Self, VerificationError> {
		Self::from_qos_json_value(&json(bytes)?, signature)
	}
}

impl<T: BorshSerialize + BorshDeserialize> PayloadWithSignature<T> {
	/// The signature's message is the QOS hash, SHA-256 of Borsh bytes.
	///
	/// # Errors
	/// Fails if Borsh cannot encode or decode the value.
	pub fn from_value_with_signed_qos_hash(
		value: &T,
		signature: Signature,
	) -> Result<Self, VerificationError> {
		let bytes = borsh::to_vec(value)
			.map_err(|_| MalformedInput("Borsh payload"))?;
		let decode = |input: &[u8]| {
			T::try_from_slice(input)
				.map_err(|_| MalformedInput("Borsh payload"))
		};
		decode(&bytes)?;
		Ok(Self {
			digest: Some(sha_256(&bytes)),
			encoding: bytes.into(),
			signature,
			decode,
		})
	}
}

impl PayloadWithSignature<ExactBytes> {
	/// Use the original bytes as the signature's message.
	#[must_use]
	pub fn from_exact_bytes(bytes: &[u8], signature: Signature) -> Self {
		Self {
			encoding: bytes.into(),
			digest: None,
			signature,
			decode: |b| Ok(ExactBytes(b.to_vec())),
		}
	}
}

impl PayloadWithSignature<Sha256Input> {
	/// Supply the entire preimage, including any domain prefix. The signature's
	/// message is SHA-256(input). Interpret the bytes only after verification.
	#[must_use]
	pub fn from_sha256_input(input: &[u8], signature: Signature) -> Self {
		Self {
			encoding: input.into(),
			digest: Some(sha_256(input)),
			signature,
			decode: |b| Ok(Sha256Input(b.to_vec())),
		}
	}
}
