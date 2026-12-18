//! Logic for decoding and validating the Nitro Secure Module Attestation
//! Document.

use aws_nitro_enclaves_cose::{
	CoseSign1,
	crypto::{Hash, MessageDigest, SignatureAlgorithm, SigningPublicKey},
	error::CoseError,
};
use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use p384::{
	PublicKey,
	ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
};
use qos_p256::P256Public;
use serde_bytes::ByteBuf;
use sha2::{Digest as _, Sha384};
use std::{marker::PhantomData, ops::Deref};

mod error;
mod syntactic_validation;
use syntactic_validation::validate_attestation_doc;

pub use error::AttestError;

pub use crate::types;

/// Signing algorithms we expect the certificates to use. Any other
/// algorithms will be considered invalid. NOTE: this list was deduced just
/// by trial and error and thus its unclear if it should include more types.
static AWS_NITRO_CERT_SIG_ALG: &[&webpki::SignatureAlgorithm] =
	&[&webpki::ECDSA_P384_SHA384];

/// AWS Nitro root CA certificate.
///
/// The root certificate can be downloaded from
/// <https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip>,
/// and it can be verified using the following SHA256 checksum:
/// `8cf60e2b2efca96c6a9e71e851d00c1b6991cc09eadbe64a6a1d1b1eb9faff7c`.
/// This official hash checksum is over the AWS-provided zip file.
/// For context and additional verification details, see
/// <https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html/>.
///
/// The `aws_root_cert.pem` contents hash as follows via SHA256:
/// `6eb9688305e4bbca67f44b59c29a0661ae930f09b5945b5d1d9ae01125c8d6c0`.
pub const AWS_ROOT_CERT_PEM: &[u8] =
	std::include_bytes!("./static/aws_root_cert.pem");

/// PCR index QOS uses for the setup manifest/key commitment.
pub const SETUP_MANIFEST_COMMITMENT_PCR_INDEX: u16 = 16;

/// PCR index QOS uses for the live manifest/key commitment.
pub const LIVE_MANIFEST_COMMITMENT_PCR_INDEX: u16 = 17;

/// PCR index for the manifest-only commitment.
pub const MANIFEST_ONLY_COMMITMENT_PCR_INDEX: u16 = 18;

/// Current Nitro attestation documents allow PCR indexes 0 through 31.
pub const ATTESTABLE_PCR_COUNT: u16 = 32;

/// SHA384 PCR byte length.
pub const PCR_SHA384_LEN: usize = 48;

/// Length of the two uncompressed P-256 points in an attested key.
pub const P256_PUBLIC_LEN: usize = 130;

/// Release-pinned initial value for QOS manifest commitment PCRs.
pub const MANIFEST_COMMITMENT_INITIAL_PCR: [u8; PCR_SHA384_LEN] =
	[0u8; PCR_SHA384_LEN];

const SETUP_MANIFEST_PCR_COMMITMENT_DOMAIN: &str =
	"qos-setup-manifest-pcr-commitment-v1";
const LIVE_MANIFEST_PCR_COMMITMENT_DOMAIN: &str =
	"qos-live-manifest-pcr-commitment-v1";
const SETUP_AUTH_PCR_DOMAIN: &str = "qos-setup-auth-key-pcr-commitment-v1";
const LIVE_AUTH_PCR_DOMAIN: &str = "qos-live-auth-key-pcr-commitment-v1";
const MANIFEST_ONLY_PCR_COMMITMENT_DOMAIN: &str =
	"qos-manifest-pcr-commitment-v1";

mod private {
	pub trait Sealed {}
}

/// A statically dispatched manifest PCR commitment kind.
pub trait ManifestCommitmentKind: private::Sealed + Copy {
	/// PCR index for this commitment kind.
	const PCR_INDEX: u16;

	/// Domain separator for this commitment kind.
	const DOMAIN: &'static str;
}

/// Setup/boot key commitment used for provisioning and key-forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup;

impl private::Sealed for Setup {}

impl ManifestCommitmentKind for Setup {
	const PCR_INDEX: u16 = SETUP_MANIFEST_COMMITMENT_PCR_INDEX;
	const DOMAIN: &'static str = SETUP_MANIFEST_PCR_COMMITMENT_DOMAIN;
}

/// Live/app key commitment used after the quorum key is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Live;

impl private::Sealed for Live {}

impl ManifestCommitmentKind for Live {
	const PCR_INDEX: u16 = LIVE_MANIFEST_COMMITMENT_PCR_INDEX;
	const DOMAIN: &'static str = LIVE_MANIFEST_PCR_COMMITMENT_DOMAIN;
}

/// Binds the manifest hash to an attested public key.
pub trait PublicKeyCommitmentKind: ManifestCommitmentKind {}

impl PublicKeyCommitmentKind for Setup {}
impl PublicKeyCommitmentKind for Live {}

/// Binds the manifest hash to an ephemeral auth key ID.
pub trait AuthCommitmentKind: ManifestCommitmentKind {
	/// The P-256 key commitment attested beside the auth key ID.
	type PublicKey: PublicKeyCommitmentKind;
}

impl AuthCommitmentKind for SetupAuth {
	type PublicKey = Setup;
}
impl AuthCommitmentKind for LiveAuth {
	type PublicKey = Live;
}

/// Setup ephemeral auth key ID bound to the manifest hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupAuth;

impl private::Sealed for SetupAuth {}

impl ManifestCommitmentKind for SetupAuth {
	const PCR_INDEX: u16 = 19;
	const DOMAIN: &'static str = SETUP_AUTH_PCR_DOMAIN;
}

/// Live ephemeral auth key ID bound to the manifest hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveAuth;

impl private::Sealed for LiveAuth {}

impl ManifestCommitmentKind for LiveAuth {
	const PCR_INDEX: u16 = 20;
	const DOMAIN: &'static str = LIVE_AUTH_PCR_DOMAIN;
}

/// Commitment to only the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestOnly;

impl private::Sealed for ManifestOnly {}

impl ManifestCommitmentKind for ManifestOnly {
	const PCR_INDEX: u16 = MANIFEST_ONLY_COMMITMENT_PCR_INDEX;
	const DOMAIN: &'static str = MANIFEST_ONLY_PCR_COMMITMENT_DOMAIN;
}

/// Expected values for manifest-backed attestation verification.
#[derive(Debug, Clone, Copy)]
pub struct ManifestAttestationInput<'a> {
	/// Expected manifest hash.
	pub manifest_hash: &'a [u8],
	/// Expected PCR0.
	pub pcr0: &'a [u8],
	/// Expected PCR1.
	pub pcr1: &'a [u8],
	/// Expected PCR2.
	pub pcr2: &'a [u8],
	/// Expected PCR3.
	pub pcr3: &'a [u8],
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestPcrCommitmentPreimage<'a> {
	domain: &'static str,
	#[serde(with = "qos_hex::serde")]
	manifest_hash: &'a [u8],
	#[serde(with = "qos_hex::serde")]
	ephemeral_public_key: &'a [u8],
}

fn manifest_pcr_commitment_preimage<K: PublicKeyCommitmentKind>(
	manifest_hash: &[u8],
	ephemeral_public_key: &[u8],
) -> Vec<u8> {
	qos_json::to_vec(&ManifestPcrCommitmentPreimage {
		domain: K::DOMAIN,
		manifest_hash,
		ephemeral_public_key,
	})
	.expect("manifest PCR commitment preimage only contains strings")
}

/// A manifest PCR commitment statically bound to its PCR index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrCommitment<K> {
	hash: [u8; PCR_SHA384_LEN],
	marker: PhantomData<K>,
}

impl<K: ManifestCommitmentKind> PcrCommitment<K> {
	/// PCR index to which this commitment must be extended.
	#[must_use]
	pub const fn pcr_index(&self) -> u16 {
		K::PCR_INDEX
	}
}

impl<K> Deref for PcrCommitment<K> {
	type Target = [u8];

	fn deref(&self) -> &Self::Target {
		&self.hash
	}
}

/// Compute the domain-separated manifest PCR commitment input.
#[must_use]
pub fn manifest_pcr_commitment<K: PublicKeyCommitmentKind>(
	manifest_hash: &[u8],
	ephemeral_public_key: &[u8],
) -> PcrCommitment<K> {
	let preimage = manifest_pcr_commitment_preimage::<K>(
		manifest_hash,
		ephemeral_public_key,
	);
	let mut hasher = Sha384::new();
	hasher.update(preimage);
	PcrCommitment { hash: hasher.finalize().into(), marker: PhantomData }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthPcrCommitmentPreimage<'a> {
	domain: &'static str,
	#[serde(with = "qos_hex::serde")]
	manifest_hash: &'a [u8],
	#[serde(with = "qos_hex::serde")]
	ephemeral_key_id: &'a [u8],
}

/// Commit the manifest hash to an ephemeral auth key ID, given as its CBOR
/// key ID record.
#[must_use]
#[expect(
	clippy::missing_panics_doc,
	reason = "the preimage holds only strings and bytes, so serialization cannot fail"
)]
pub fn auth_pcr_commitment<K: AuthCommitmentKind>(
	manifest_hash: &[u8],
	ephemeral_key_id: &[u8],
) -> PcrCommitment<K> {
	let preimage = qos_json::to_vec(&AuthPcrCommitmentPreimage {
		domain: K::DOMAIN,
		manifest_hash,
		ephemeral_key_id,
	})
	.expect("auth PCR preimage serializes");
	PcrCommitment { hash: Sha384::digest(preimage).into(), marker: PhantomData }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestOnlyPcrCommitmentPreimage<'a> {
	domain: &'static str,
	#[serde(with = "qos_hex::serde")]
	manifest_hash: &'a [u8],
}

fn manifest_only_pcr_commitment_preimage(manifest_hash: &[u8]) -> Vec<u8> {
	qos_json::to_vec(&ManifestOnlyPcrCommitmentPreimage {
		domain: ManifestOnly::DOMAIN,
		manifest_hash,
	})
	.expect("manifest PCR commitment preimage only contains strings")
}

/// Compute the domain-separated, ephemeral-free manifest PCR commitment input.
#[must_use]
pub fn manifest_only_pcr_commitment(
	manifest_hash: &[u8],
) -> PcrCommitment<ManifestOnly> {
	let preimage = manifest_only_pcr_commitment_preimage(manifest_hash);
	let mut hasher = Sha384::new();
	hasher.update(preimage);
	PcrCommitment { hash: hasher.finalize().into(), marker: PhantomData }
}

/// Compute the SHA384 PCR extension value.
///
/// Nitro PCR3/PCR4 documentation models PCR extension as hashing the
/// 48-byte zero value followed by the measurement input, which corresponds to
/// SHA384(current PCR || data).
///
/// # Errors
///
/// Returns [`AttestError::InvalidPcr`] if `current_pcr` is not a SHA384 PCR.
pub fn pcr_extend_sha384(
	current_pcr: &[u8],
	data: &[u8],
) -> Result<[u8; PCR_SHA384_LEN], AttestError> {
	if current_pcr.len() != PCR_SHA384_LEN {
		return Err(AttestError::InvalidPcr);
	}

	let mut hasher = Sha384::new();
	hasher.update(current_pcr);
	hasher.update(data);
	Ok(hasher.finalize().into())
}

/// Compute the expected manifest commitment PCR value.
///
/// # Errors
///
/// Returns [`AttestError::InvalidPcr`] if the pinned initial PCR value is
/// malformed.
pub fn expected_manifest_commitment_pcr<K: PublicKeyCommitmentKind>(
	manifest_hash: &[u8],
	ephemeral_public_key: &[u8],
) -> Result<[u8; PCR_SHA384_LEN], AttestError> {
	let commitment =
		manifest_pcr_commitment::<K>(manifest_hash, ephemeral_public_key);
	pcr_extend_sha384(&MANIFEST_COMMITMENT_INITIAL_PCR, &commitment)
}

/// Compute the expected auth key commitment PCR value. `ephemeral_key_id` is
/// the CBOR key ID record.
///
/// # Errors
///
/// Returns [`AttestError::InvalidPcr`] if the pinned initial PCR value is
/// malformed.
pub fn expected_auth_commitment_pcr<K: AuthCommitmentKind>(
	manifest_hash: &[u8],
	ephemeral_key_id: &[u8],
) -> Result<[u8; PCR_SHA384_LEN], AttestError> {
	let commitment = auth_pcr_commitment::<K>(manifest_hash, ephemeral_key_id);
	pcr_extend_sha384(&MANIFEST_COMMITMENT_INITIAL_PCR, &commitment)
}

/// Compute the expected manifest-only commitment PCR value.
///
/// # Errors
/// Returns [`AttestError::InvalidPcr`] for a malformed initial PCR.
pub fn expected_manifest_only_commitment_pcr(
	manifest_hash: &[u8],
) -> Result<[u8; PCR_SHA384_LEN], AttestError> {
	let commitment = manifest_only_pcr_commitment(manifest_hash);
	pcr_extend_sha384(&MANIFEST_COMMITMENT_INITIAL_PCR, &commitment)
}

/// Verify QOS PCR state in an attestation document.
///
/// # Errors
///
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_manifest_commitment<
	K: PublicKeyCommitmentKind,
>(
	attestation_doc: &AttestationDoc,
	manifest_hash: &[u8],
) -> Result<(), AttestError> {
	require_attestable_pcrs(attestation_doc)?;
	let public_key = attestation_doc
		.public_key
		.as_ref()
		.ok_or(AttestError::MissingPubKey)?;
	let expected = expected_manifest_commitment_pcr::<K>(
		manifest_hash,
		public_key.as_ref(),
	)?;
	verify_attestation_doc_pcr(attestation_doc, K::PCR_INDEX, &expected)
}

/// Verify the manifest-only PCR18 commitment.
///
/// Kept separate from [`verify_attestation_doc_against_manifest`] for documents
/// produced before PCR18 existed.
///
/// # Errors
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_manifest_only_commitment(
	attestation_doc: &AttestationDoc,
	manifest_hash: &[u8],
) -> Result<(), AttestError> {
	require_attestable_pcrs(attestation_doc)?;
	let expected = expected_manifest_only_commitment_pcr(manifest_hash)?;
	verify_attestation_doc_pcr(
		attestation_doc,
		MANIFEST_ONLY_COMMITMENT_PCR_INDEX,
		&expected,
	)
}

fn require_attestable_pcrs(
	attestation_doc: &AttestationDoc,
) -> Result<(), AttestError> {
	for idx in 0..ATTESTABLE_PCR_COUNT as usize {
		if !attestation_doc.pcrs.contains_key(&idx) {
			// the max idx is originally cast from a u16
			#[allow(clippy::cast_possible_truncation)]
			return Err(AttestError::MissingPcr { index: idx as u16 });
		}
	}
	Ok(())
}

fn verify_attestation_doc_pcr(
	attestation_doc: &AttestationDoc,
	pcr_index: u16,
	expected: &[u8],
) -> Result<(), AttestError> {
	let actual = attestation_doc
		.pcrs
		.get(&usize::from(pcr_index))
		.ok_or(AttestError::MissingPcr { index: pcr_index })?;

	if actual.as_ref() != expected {
		return Err(AttestError::DifferentPcr {
			index: pcr_index,
			expected: qos_hex::encode(expected),
			actual: qos_hex::encode(actual.as_ref()),
		});
	}

	Ok(())
}

/// Verify a standard QOS attestation document.
///
/// # Errors
///
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_against_manifest<K: PublicKeyCommitmentKind>(
	attestation_doc: &AttestationDoc,
	expected: ManifestAttestationInput<'_>,
) -> Result<(), AttestError> {
	verify_attestation_doc_against_user_input(
		attestation_doc,
		expected.manifest_hash,
		expected.pcr0,
		expected.pcr1,
		expected.pcr2,
		expected.pcr3,
	)?;
	verify_attestation_doc_manifest_commitment::<K>(
		attestation_doc,
		expected.manifest_hash,
	)?;

	Ok(())
}

/// Verify an auth-committing attestation; return its P-256 key and auth ID.
///
/// # Errors
///
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_against_manifest_auth<
	'a,
	K: AuthCommitmentKind,
>(
	attestation_doc: &'a AttestationDoc,
	expected: ManifestAttestationInput<'_>,
) -> Result<(Option<P256Public>, &'a [u8]), AttestError> {
	verify_attestation_doc_against_user_input(
		attestation_doc,
		expected.manifest_hash,
		expected.pcr0,
		expected.pcr1,
		expected.pcr2,
		expected.pcr3,
	)?;
	require_attestable_pcrs(attestation_doc)?;
	let public_key: &[u8] = attestation_doc
		.public_key
		.as_deref()
		.ok_or(AttestError::MissingPubKey)?;
	let (p256_pcr, p256, auth_id) = if K::PCR_INDEX == SetupAuth::PCR_INDEX
		&& public_key.len() < P256_PUBLIC_LEN
	{
		(MANIFEST_COMMITMENT_INITIAL_PCR, None, public_key)
	} else {
		let (p256, auth_id) = public_key
			.split_at_checked(P256_PUBLIC_LEN)
			.ok_or(AttestError::InvalidPubKey)?;
		(
			expected_manifest_commitment_pcr::<K::PublicKey>(
				expected.manifest_hash,
				p256,
			)?,
			Some(
				P256Public::from_bytes(p256)
					.map_err(|_| AttestError::InvalidPubKey)?,
			),
			auth_id,
		)
	};
	if auth_id.is_empty() {
		return Err(AttestError::InvalidPubKey);
	}
	verify_attestation_doc_pcr(
		attestation_doc,
		K::PublicKey::PCR_INDEX,
		&p256_pcr,
	)?;
	verify_attestation_doc_pcr(
		attestation_doc,
		K::PCR_INDEX,
		&expected_auth_commitment_pcr::<K>(expected.manifest_hash, auth_id)?,
	)?;
	Ok((p256, auth_id))
}

/// Verify a setup/boot QOS attestation document.
///
/// # Errors
///
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_against_manifest_setup(
	attestation_doc: &AttestationDoc,
	expected: ManifestAttestationInput<'_>,
) -> Result<(), AttestError> {
	verify_attestation_doc_against_manifest::<Setup>(attestation_doc, expected)
}

/// Verify a live/app QOS attestation document.
///
/// # Errors
///
/// Returns [`AttestError`] if validation fails.
pub fn verify_attestation_doc_against_manifest_live(
	attestation_doc: &AttestationDoc,
	expected: ManifestAttestationInput<'_>,
) -> Result<(), AttestError> {
	verify_attestation_doc_against_manifest::<Live>(attestation_doc, expected)
}

/// Extract a DER encoded certificate from bytes representing a PEM encoded
/// certificate.
///
/// # Errors
///
/// Returns [`AttestError::PemDecodingError`] if the PEM cannot be decoded.
pub fn cert_from_pem(pem: &[u8]) -> Result<Vec<u8>, AttestError> {
	let (_, doc) =
		x509_cert::der::Document::from_pem(&String::from_utf8_lossy(pem))
			.map_err(|_| AttestError::PemDecodingError)?;
	Ok(doc.to_vec())
}

/// Verify that `attestation_doc` matches the specified parameters.
///
/// This checks the legacy/user-supplied attestation fields and PCR0 through
/// PCR3 only.
///
/// To learn more about the attestation document fields see:
/// <https://github.com/aws/aws-nitro-enclaves-nsm-api/blob/main/docs/attestation_process.md#22-attestation-document-specification/>.
///
/// # Arguments
///
/// * `attestation_doc` - the attestation document to verify.
/// * `user_data` - expected value of the `user_data` field.
/// * `pcr0` - expected value of PCR index 0.
/// * `pcr1` - expected value of PCR index 1.
/// * `pcr2` - expected value of PCR index 3.
///
/// # Errors
///
/// Returns [`AttestError`] if any field is missing or does not match the
/// expected value.
pub fn verify_attestation_doc_against_user_input(
	attestation_doc: &AttestationDoc,
	user_data: &[u8],
	pcr0: &[u8],
	pcr1: &[u8],
	pcr2: &[u8],
	pcr3: &[u8],
) -> Result<(), AttestError> {
	let doc_user_data = attestation_doc
		.user_data
		.as_ref()
		.ok_or(AttestError::MissingUserData)?
		.to_vec();
	if user_data != doc_user_data {
		return Err(AttestError::DifferentUserData {
			expected: qos_hex::encode(user_data),
			actual: qos_hex::encode(&doc_user_data),
		});
	}

	// nonce is none
	if attestation_doc.nonce.is_some() {
		return Err(AttestError::UnexpectedAttestationDocNonce);
	}

	let doc_pcr0 = attestation_doc
		.pcrs
		.get(&0)
		.ok_or(AttestError::MissingPcr0)?
		.clone()
		.into_vec();
	if pcr0 != doc_pcr0 {
		return Err(AttestError::DifferentPcr0 {
			expected: qos_hex::encode(pcr0),
			actual: qos_hex::encode(&doc_pcr0),
		});
	}

	// pcr1 matches
	let doc_pcr1 = attestation_doc
		.pcrs
		.get(&1)
		.ok_or(AttestError::MissingPcr1)?
		.clone()
		.into_vec();
	if pcr1 != doc_pcr1 {
		return Err(AttestError::DifferentPcr1 {
			expected: qos_hex::encode(pcr1),
			actual: qos_hex::encode(&doc_pcr1),
		});
	}

	// pcr2 matches
	let doc_pcr2 = attestation_doc
		.pcrs
		.get(&2)
		.ok_or(AttestError::MissingPcr2)?
		.clone()
		.into_vec();
	if pcr2 != doc_pcr2 {
		return Err(AttestError::DifferentPcr2 {
			expected: qos_hex::encode(pcr2),
			actual: qos_hex::encode(&doc_pcr2),
		});
	}

	// pcr3 matches
	let doc_pcr3 = attestation_doc
		.pcrs
		.get(&3)
		.ok_or(AttestError::MissingPcr3)?
		.clone()
		.into_vec();
	if pcr3 != doc_pcr3 {
		return Err(AttestError::DifferentPcr3 {
			expected: qos_hex::encode(pcr3),
			actual: qos_hex::encode(&doc_pcr3),
		});
	}

	Ok(())
}

/// Extract the DER encoded `AttestationDoc` from the nitro secure module
/// (nsm) provided COSE Sign1 structure.
///
/// WARNING: This will not perform any validation of the attestation doc and
/// should not be used directly in production; instead use
/// [`attestation_doc_from_der`].
///
/// # Arguments
///
/// * `cose_sign1_der` - the DER encoded COSE Sign1 structure containing the
///   attestation document payload.
///
/// # Errors
///
/// Returns [`AttestError`] if the COSE Sign1 structure or attestation
/// document cannot be decoded.
pub fn unsafe_attestation_doc_from_der(
	cose_sign1_der: &[u8],
) -> Result<AttestationDoc, AttestError> {
	let cose_sign1 = CoseSign1::from_bytes(cose_sign1_der)
		.map_err(|_| AttestError::InvalidCOSESign1Structure)?;

	let raw_attestation_doc = cose_sign1
		.get_payload::<Sha2>(None)
		.map_err(|_| AttestError::InvalidCOSESign1Structure)?;

	AttestationDoc::from_binary(&raw_attestation_doc[..]).map_err(Into::into)
}

/// Extract the DER encoded `AttestationDoc` from the nitro secure module
/// (nsm) provided COSE Sign1 structure. This function will verify the
/// root certificate authority via the CA bundle and verify that the end
/// entity certificate signed the COSE Sign1 structure.
///
/// While this does some basic verification, it is up to the user to verify
///
/// # Arguments
///
/// * `cose_sign1_der` - the DER encoded COSE Sign1 structure containing the
///   attestation document payload.
/// * `root_cert` - the DER encoded root certificate. This should be a hardcoded
///   root certificate from amazon and its authenticity should be validated out
///   of band.
/// * `validation_time` - a moment in time that the certificates should be
///   valid. This is measured in seconds since the unix epoch. Most likely this
///   will be the current time.
///
/// # Errors
///
/// Returns [`AttestError`] if the COSE Sign1 structure cannot be decoded,
/// the certificate chain is invalid, or signature verification fails.
pub fn attestation_doc_from_der(
	cose_sign1_der: &[u8],
	root_cert: &[u8],
	validation_time: u64, // seconds since unix epoch
) -> Result<AttestationDoc, AttestError> {
	let attestation_doc = unsafe_attestation_doc_from_der(cose_sign1_der)?;
	let cose_sign1 = CoseSign1::from_bytes(cose_sign1_der)
		.map_err(|_| AttestError::InvalidCOSESign1Structure)?;

	validate_attestation_doc(&attestation_doc)?;

	verify_certificate_chain(
		&attestation_doc.cabundle,
		root_cert,
		&attestation_doc.certificate,
		validation_time,
	)?;
	verify_cose_sign1_sig(&attestation_doc.certificate, &cose_sign1)?;
	Ok(attestation_doc)
}

/// Verify the certificate chain against the root & end entity certificates.
fn verify_certificate_chain(
	cabundle: &[ByteBuf],
	root_cert: &[u8],
	end_entity_certificate: &[u8],
	validation_time: u64,
) -> Result<(), AttestError> {
	// Bundle starts with root certificate - we want to replace the root
	// with our hardcoded known certificate, so we remove the root
	// (first element). Ordering is: root cert .. intermediate certs ..
	// end entity cert.
	let intermediate_certs: Vec<_> =
		cabundle[1..].iter().map(|x| x.as_slice()).collect();

	let anchor = vec![webpki::TrustAnchor::try_from_cert_der(root_cert)?];
	let anchors = webpki::TlsServerTrustAnchors(&anchor);

	let cert = webpki::EndEntityCert::try_from(end_entity_certificate)?;
	cert.verify_is_valid_tls_server_cert(
		AWS_NITRO_CERT_SIG_ALG,
		&anchors,
		&intermediate_certs,
		webpki::Time::from_seconds_since_unix_epoch(validation_time),
	)
	.map_err(AttestError::InvalidCertChain)?;

	Ok(())
}

/// Check that cose sign1 structure is signed with the key in the end
/// entity certificate.
fn verify_cose_sign1_sig(
	end_entity_certificate: &[u8],
	cose_sign1: &CoseSign1,
) -> Result<(), AttestError> {
	use x509_cert::{
		certificate::{Certificate, Version},
		der::Decode,
	};

	let ee_cert = Certificate::from_der(end_entity_certificate)
		.map_err(|_| AttestError::FailedToParseCert)?;

	// Expect v3
	if ee_cert.tbs_certificate().version() != Version::V3 {
		return Err(AttestError::InvalidEndEntityCert);
	}

	// The ASN.1 format of certificates wraps the `subject_public_key` as BIT STRING type,
	// which can optionally have 1 to 7 bits in the last octet marked as unused but still sent on the wire
	// The `der` crate doesn't have an automatic conversion (masking) function if unused_bits() > 0,
	// and the raw_bytes() data of those bits can be non-zero (!)
	//
	// Since we expect the wrapped inner data to be of OCTET STRING type and unused_bits() == 0,
	// we can use `as_bytes()` which returns `None` if the underlying BitString has unused bits
	// and treat that case as a decode failure
	let pub_key = ee_cert
		.tbs_certificate()
		.subject_public_key_info()
		.subject_public_key
		.as_bytes()
		.ok_or(AttestError::FailedDecodeKeyFromCert)?;

	// Decode the public key from `Elliptic-Curve-Point-to-Octet-String`
	let key = PublicKey::from_sec1_bytes(pub_key)
		.map_err(|_| AttestError::FailedDecodeKeyFromCert)?;
	let key_wrapped = P384PubKey(key);

	// Verify the signature against the extracted public key
	let is_valid_sig = cose_sign1
		.verify_signature::<Sha2>(&key_wrapped)
		.map_err(|_| AttestError::InvalidCOSESign1Signature)?;

	if is_valid_sig {
		Ok(())
	} else {
		Err(AttestError::InvalidCOSESign1Signature)
	}
}

struct P384PubKey(p384::PublicKey);
impl SigningPublicKey for P384PubKey {
	fn get_parameters(
		&self,
	) -> Result<(SignatureAlgorithm, MessageDigest), CoseError> {
		Ok((SignatureAlgorithm::ES384, MessageDigest::Sha384))
	}

	fn verify(
		&self,
		digest: &[u8],
		signature: &[u8],
	) -> Result<bool, CoseError> {
		let signature_wrapped = Signature::from_slice(signature)
			.map_err(|e| CoseError::SignatureError(Box::new(e)))?;

		let verifier = VerifyingKey::from(self.0);
		verifier
			.verify_prehash(digest, &signature_wrapped)
			.map(|()| true)
			.map_err(|e| CoseError::SignatureError(Box::new(e)))
	}
}

pub(crate) struct Sha2;
impl Hash for Sha2 {
	fn hash(digest: MessageDigest, data: &[u8]) -> Result<Vec<u8>, CoseError> {
		use sha2::Digest as _;
		match digest {
			MessageDigest::Sha256 => Ok(sha2::Sha256::digest(data).to_vec()),
			MessageDigest::Sha384 => Ok(sha2::Sha384::digest(data).to_vec()),
			MessageDigest::Sha512 => Ok(sha2::Sha512::digest(data).to_vec()),
		}
	}
}

#[cfg(test)]
mod test {
	use std::collections::BTreeMap;

	use aws_nitro_enclaves_cose::{
		crypto::SigningPrivateKey, header_map::HeaderMap,
	};
	use aws_nitro_enclaves_nsm_api::api::Digest;
	use p384::{SecretKey, ecdsa::SigningKey, elliptic_curve::Generate};

	use super::*;
	use crate::mock::{
		MOCK_NSM_ATTESTATION_DOCUMENT, MOCK_PCR0, MOCK_PCR1, MOCK_PCR2,
		MOCK_PCR3, MOCK_SECONDS_SINCE_EPOCH,
		MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT,
	};

	// Public domain work: Pride and Prejudice by Jane Austen, taken from https://www.gutenberg.org/files/1342/1342.txt
	const TEXT: &[u8] = b"It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife.";

	fn manifest_commitment_attestation_doc<K: PublicKeyCommitmentKind>(
		manifest_hash: &[u8],
		public_key: &[u8],
	) -> AttestationDoc {
		let expected_pcr =
			expected_manifest_commitment_pcr::<K>(manifest_hash, public_key)
				.unwrap();
		commitment_attestation_doc(
			K::PCR_INDEX,
			expected_pcr,
			manifest_hash,
			public_key,
		)
	}

	fn manifest_only_commitment_attestation_doc(
		manifest_hash: &[u8],
		public_key: &[u8],
	) -> AttestationDoc {
		commitment_attestation_doc(
			MANIFEST_ONLY_COMMITMENT_PCR_INDEX,
			expected_manifest_only_commitment_pcr(manifest_hash).unwrap(),
			manifest_hash,
			public_key,
		)
	}

	fn commitment_attestation_doc(
		pcr_index: u16,
		expected_pcr: [u8; PCR_SHA384_LEN],
		manifest_hash: &[u8],
		public_key: &[u8],
	) -> AttestationDoc {
		let mut pcrs = BTreeMap::new();
		for idx in 0..ATTESTABLE_PCR_COUNT {
			pcrs.insert(usize::from(idx), ByteBuf::from(vec![0u8; 48]));
		}
		pcrs.insert(
			usize::from(pcr_index),
			ByteBuf::from(expected_pcr.to_vec()),
		);

		AttestationDoc {
			module_id: "test-module".into(),
			digest: Digest::SHA384,
			timestamp: 1,
			pcrs,
			certificate: ByteBuf::new(),
			cabundle: vec![],
			public_key: Some(ByteBuf::from(public_key.to_vec())),
			user_data: Some(ByteBuf::from(manifest_hash.to_vec())),
			nonce: None,
		}
	}

	struct P384PrivateKey(p384::SecretKey);
	impl SigningPrivateKey for P384PrivateKey {
		fn sign(&self, digest: &[u8]) -> Result<Vec<u8>, CoseError> {
			use p384::ecdsa::signature::hazmat::PrehashSigner as _;
			let signer = SigningKey::from(&self.0);

			signer
				.sign_prehash(digest)
				.map(|sig: Signature| sig.to_vec())
				.map_err(|e| CoseError::SignatureError(Box::new(e)))
		}
	}
	impl SigningPublicKey for P384PrivateKey {
		fn get_parameters(
			&self,
		) -> Result<(SignatureAlgorithm, MessageDigest), CoseError> {
			Ok((SignatureAlgorithm::ES384, MessageDigest::Sha384))
		}

		fn verify(
			&self,
			digest: &[u8],
			signature: &[u8],
		) -> Result<bool, CoseError> {
			let signature_wrapped = Signature::from_slice(signature)
				.map_err(|e| CoseError::SignatureError(Box::new(e)))?;

			let verifier = VerifyingKey::from(self.0.public_key());
			verifier
				.verify_prehash(digest, &signature_wrapped)
				.map(|()| true)
				.map_err(|e| CoseError::SignatureError(Box::new(e)))
		}
	}

	fn generate_p384() -> (P384PrivateKey, P384PubKey) {
		// Taken from aws-nitro-enclaves-cose tests
		let secret = hex_literal::hex!(
			"55c6aa815a31741bc37f0ffddea73af2397bad640816ef22bfb689efc1b6cc68
		2a73f7e5a657248e3abad500e46d5afc"
		);
		let private = p384::SecretKey::from_slice(&secret).unwrap();
		let public = private.public_key();

		(P384PrivateKey(private), P384PubKey(public))
	}

	#[test]
	fn manifest_pcr_commitment_preimage_uses_qos_json() {
		let preimage =
			manifest_pcr_commitment_preimage::<Setup>(&[1, 2], &[3, 4]);

		assert_eq!(
			String::from_utf8(preimage).unwrap(),
			r#"{"domain":"qos-setup-manifest-pcr-commitment-v1","ephemeralPublicKey":"0304","manifestHash":"0102"}"#
		);
	}

	#[test]
	fn manifest_only_pcr_commitment_preimage_uses_qos_json() {
		let preimage = manifest_only_pcr_commitment_preimage(&[1, 2]);

		assert_eq!(
			String::from_utf8(preimage).unwrap(),
			r#"{"domain":"qos-manifest-pcr-commitment-v1","manifestHash":"0102"}"#
		);
	}

	#[test]
	fn pcr_extend_sha384_matches_aws_pcr3_example() {
		let role_arn = b"arn:aws:iam::123456789012:role/Webserver";
		let pcr = pcr_extend_sha384(&[0u8; 48], role_arn).unwrap();

		assert_eq!(
			qos_hex::encode(&pcr),
			"78fce75db17cd4e0a3fb8dad3ad128ca5e77edbb2b2c7f75329dccd99aa5f6ef4fc1f1a452e315b9e98f9e312e6921e6"
		);
	}

	#[test]
	fn manifest_commitment_pcr_test_vectors() {
		// Test vectors documented in docs/attestation_verification.md.
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];

		let setup_commitment =
			manifest_pcr_commitment::<Setup>(&manifest_hash, &public_key);
		assert_eq!(
			qos_hex::encode(&setup_commitment),
			"e5997907ea1b7204c7a8890ae76d8d70b05f37d3bdda729d6b4c1febc55c7f3ecae51ce4746f136c07527c00b1298876"
		);
		let setup_pcr = expected_manifest_commitment_pcr::<Setup>(
			&manifest_hash,
			&public_key,
		)
		.unwrap();
		assert_eq!(
			qos_hex::encode(&setup_pcr),
			"f3e7209964e7d8f4915cc6038ec22d6dcdfcbea625b98f8a1a338e24407f122803f79be43ab65a4c4ad32a52b2c6ab4e"
		);

		let live_commitment =
			manifest_pcr_commitment::<Live>(&manifest_hash, &public_key);
		assert_eq!(
			qos_hex::encode(&live_commitment),
			"47a6e41fa6bbd0e9f46829dbcaf359829934b4fdbbcce099e508aab4127332c5812f385a4e9133ec3db812aa00be2b3f"
		);
		let live_pcr = expected_manifest_commitment_pcr::<Live>(
			&manifest_hash,
			&public_key,
		)
		.unwrap();
		assert_eq!(
			qos_hex::encode(&live_pcr),
			"afb56dbbe66008a5b6f190b81cf4e63603e15bf24bc6a93a135b82f8b1bb72ac4d3a0a191a20b3fd77e5b9333677b7fc"
		);

		assert_eq!(setup_commitment.pcr_index(), 16);
		assert_eq!(live_commitment.pcr_index(), 17);
		assert_eq!(MANIFEST_COMMITMENT_INITIAL_PCR, [0u8; 48]);
	}

	#[test]
	fn manifest_only_commitment_pcr_test_vectors() {
		let manifest_hash = [1u8; 32];

		let commitment = manifest_only_pcr_commitment(&manifest_hash);
		assert_eq!(
			qos_hex::encode(&commitment),
			"74b12fb2cc4590289fa6616a740ded4dc71385f146732a4ddd6145da0d6dcda5b44ac453b03b02e405449bd499292f3a"
		);
		let pcr =
			expected_manifest_only_commitment_pcr(&manifest_hash).unwrap();
		assert_eq!(
			qos_hex::encode(&pcr),
			"1bfb05bb6997f6af32495386dc8f24851579ed18997c47b01636d6376cb9347d7c394b1b539b599068983410531c6adf"
		);

		assert_eq!(MANIFEST_ONLY_COMMITMENT_PCR_INDEX, 18);
		assert_ne!(
			pcr,
			expected_manifest_only_commitment_pcr(&[2u8; 32]).unwrap()
		);
		assert_ne!(
			&*commitment,
			&*manifest_pcr_commitment::<Setup>(&manifest_hash, &[])
		);
		assert_ne!(
			&*commitment,
			&*manifest_pcr_commitment::<Live>(&manifest_hash, &[])
		);
	}

	#[test]
	fn manifest_only_verification_works_without_public_key() {
		let manifest_hash = [1u8; 32];
		let mut attestation_doc = manifest_only_commitment_attestation_doc(
			&manifest_hash,
			&[3u8; 65],
		);
		attestation_doc.public_key = None;

		verify_attestation_doc_manifest_only_commitment(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap();
	}

	#[test]
	fn verify_attestation_doc_manifest_only_commitment_rejects_invalid_input() {
		let mut attestation_doc =
			manifest_only_commitment_attestation_doc(&[1u8; 32], &[3u8; 65]);

		let err = verify_attestation_doc_manifest_only_commitment(
			&attestation_doc,
			&[2u8; 32],
		)
		.unwrap_err();

		assert!(
			matches!(err, AttestError::DifferentPcr { index, .. } if index == MANIFEST_ONLY_COMMITMENT_PCR_INDEX)
		);
		attestation_doc.pcrs.remove(&5);

		let err = verify_attestation_doc_manifest_only_commitment(
			&attestation_doc,
			&[1u8; 32],
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::MissingPcr { index } if index == 5));
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_works() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let attestation_doc = manifest_commitment_attestation_doc::<Setup>(
			&manifest_hash,
			&public_key,
		);

		verify_attestation_doc_manifest_commitment::<Setup>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap();
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_live_works() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let attestation_doc = manifest_commitment_attestation_doc::<Live>(
			&manifest_hash,
			&public_key,
		);

		verify_attestation_doc_manifest_commitment::<Live>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap();
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_rejects_wrong_kind() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let attestation_doc = manifest_commitment_attestation_doc::<Setup>(
			&manifest_hash,
			&public_key,
		);

		let err = verify_attestation_doc_manifest_commitment::<Live>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap_err();

		assert!(
			matches!(err, AttestError::DifferentPcr { index, .. } if index == LIVE_MANIFEST_COMMITMENT_PCR_INDEX)
		);
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_rejects_live_as_setup() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let attestation_doc = manifest_commitment_attestation_doc::<Live>(
			&manifest_hash,
			&public_key,
		);

		let err = verify_attestation_doc_manifest_commitment::<Setup>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap_err();

		assert!(
			matches!(err, AttestError::DifferentPcr { index, .. } if index == SETUP_MANIFEST_COMMITMENT_PCR_INDEX)
		);
	}

	#[test]
	fn verify_attestation_doc_against_manifest_rejects_bad_pcr2() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let attestation_doc = manifest_commitment_attestation_doc::<Setup>(
			&manifest_hash,
			&public_key,
		);

		let err = verify_attestation_doc_against_manifest::<Setup>(
			&attestation_doc,
			ManifestAttestationInput {
				manifest_hash: &manifest_hash,
				pcr0: &[0u8; PCR_SHA384_LEN],
				pcr1: &[0u8; PCR_SHA384_LEN],
				pcr2: &[9u8; PCR_SHA384_LEN],
				pcr3: &[0u8; PCR_SHA384_LEN],
			},
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentPcr2 { .. }));
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_rejects_mismatched_key() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let mut attestation_doc = manifest_commitment_attestation_doc::<Setup>(
			&manifest_hash,
			&public_key,
		);
		attestation_doc.public_key = Some(ByteBuf::from(vec![4u8; 65]));

		let err = verify_attestation_doc_manifest_commitment::<Setup>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap_err();

		assert!(
			matches!(err, AttestError::DifferentPcr { index, .. } if index == SETUP_MANIFEST_COMMITMENT_PCR_INDEX)
		);
	}

	#[test]
	fn verify_attestation_doc_manifest_commitment_rejects_missing_range_pcr() {
		let manifest_hash = [1u8; 32];
		let public_key = [3u8; 65];
		let mut attestation_doc = manifest_commitment_attestation_doc::<Setup>(
			&manifest_hash,
			&public_key,
		);
		attestation_doc.pcrs.remove(&31);

		let err = verify_attestation_doc_manifest_commitment::<Setup>(
			&attestation_doc,
			&manifest_hash,
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::MissingPcr { index: 31 }));
	}

	#[test]
	fn cose_sign1_ec384_validate() {
		let (_, ec_public) = generate_p384();

		// Taken from aws-nitro-enclaves-cose tests
		let cose_doc = CoseSign1::from_bytes(&[
			0x84, /* Protected: {1: -35} */
			0x44, 0xA1, 0x01, 0x38, 0x22, /* Unprotected: {4: '11'} */
			0xA1, 0x04, 0x42, 0x31, 0x31, /* payload: */
			0x58, 0x75, 0x49, 0x74, 0x20, 0x69, 0x73, 0x20, 0x61, 0x20, 0x74,
			0x72, 0x75, 0x74, 0x68, 0x20, 0x75, 0x6E, 0x69, 0x76, 0x65, 0x72,
			0x73, 0x61, 0x6C, 0x6C, 0x79, 0x20, 0x61, 0x63, 0x6B, 0x6E, 0x6F,
			0x77, 0x6C, 0x65, 0x64, 0x67, 0x65, 0x64, 0x2C, 0x20, 0x74, 0x68,
			0x61, 0x74, 0x20, 0x61, 0x20, 0x73, 0x69, 0x6E, 0x67, 0x6C, 0x65,
			0x20, 0x6D, 0x61, 0x6E, 0x20, 0x69, 0x6E, 0x20, 0x70, 0x6F, 0x73,
			0x73, 0x65, 0x73, 0x73, 0x69, 0x6F, 0x6E, 0x20, 0x6F, 0x66, 0x20,
			0x61, 0x20, 0x67, 0x6F, 0x6F, 0x64, 0x20, 0x66, 0x6F, 0x72, 0x74,
			0x75, 0x6E, 0x65, 0x2C, 0x20, 0x6D, 0x75, 0x73, 0x74, 0x20, 0x62,
			0x65, 0x20, 0x69, 0x6E, 0x20, 0x77, 0x61, 0x6E, 0x74, 0x20, 0x6F,
			0x66, 0x20, 0x61, 0x20, 0x77, 0x69, 0x66, 0x65,
			0x2E, /* signature - length 48 x 2 */
			0x58, 0x60, /* R: */
			0xCD, 0x42, 0xD2, 0x76, 0x32, 0xD5, 0x41, 0x4E, 0x4B, 0x54, 0x5C,
			0x95, 0xFD, 0xE6, 0xE3, 0x50, 0x5B, 0x93, 0x58, 0x0F, 0x4B, 0x77,
			0x31, 0xD1, 0x4A, 0x86, 0x52, 0x31, 0x75, 0x26, 0x6C, 0xDE, 0xB2,
			0x4A, 0xFF, 0x2D, 0xE3, 0x36, 0x4E, 0x9C, 0xEE, 0xE9, 0xF9, 0xF7,
			0x95, 0xA0, 0x15, 0x15, /* S: */
			0x5B, 0xC7, 0x12, 0xAA, 0x28, 0x63, 0xE2, 0xAA, 0xF6, 0x07, 0x8A,
			0x81, 0x90, 0x93, 0xFD, 0xFC, 0x70, 0x59, 0xA3, 0xF1, 0x46, 0x7F,
			0x64, 0xEC, 0x7E, 0x22, 0x1F, 0xD1, 0x63, 0xD8, 0x0B, 0x3B, 0x55,
			0x26, 0x25, 0xCF, 0x37, 0x9D, 0x1C, 0xBB, 0x9E, 0x51, 0x38, 0xCC,
			0xD0, 0x7A, 0x19, 0x31,
		])
		.unwrap();

		// Accepts valid key
		assert!(cose_doc.verify_signature::<Sha2>(&ec_public).is_ok());
		assert_eq!(
			cose_doc.get_payload::<Sha2>(Some(&ec_public)).unwrap(),
			TEXT
		);

		// Rejects incorrect key
		let random_private = SecretKey::generate();
		let random_public = random_private.public_key();

		assert!(
			cose_doc
				.verify_signature::<Sha2>(&P384PubKey(random_public))
				.is_err()
		);

		assert!(
			cose_doc
				.get_payload::<Sha2>(Some(&P384PubKey(random_public)))
				.is_err()
		);
	}

	#[test]
	fn attestation_doc_from_der_works_with_valid_payload() {
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		assert!(
			attestation_doc_from_der(
				MOCK_NSM_ATTESTATION_DOCUMENT,
				&root_cert[..],
				MOCK_SECONDS_SINCE_EPOCH,
			)
			.is_ok()
		);
	}

	#[test]
	fn attestation_doc_from_der_time_is_late() {
		let day_after = MOCK_SECONDS_SINCE_EPOCH + 86400;
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		let err_result = attestation_doc_from_der(
			MOCK_NSM_ATTESTATION_DOCUMENT,
			&root_cert[..],
			day_after,
		);

		match err_result {
			Err(AttestError::InvalidCertChain(webpki::Error::CertExpired)) => {}
			_ => panic!("{err_result:?}"),
		}
	}

	#[test]
	fn attestation_doc_from_der_time_is_early() {
		let day_before = MOCK_SECONDS_SINCE_EPOCH - 86400;
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		let err_result = attestation_doc_from_der(
			MOCK_NSM_ATTESTATION_DOCUMENT,
			&root_cert[..],
			day_before,
		);

		match err_result {
			Err(AttestError::InvalidCertChain(
				webpki::Error::CertNotValidYet,
			)) => {}
			_ => panic!("{err_result:?}"),
		}
	}

	#[test]
	fn attestation_doc_from_der_corrupt_cabundle() {
		let (private, _) = generate_p384();
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		let attestation_doc = attestation_doc_from_der(
			MOCK_NSM_ATTESTATION_DOCUMENT,
			&root_cert[..],
			MOCK_SECONDS_SINCE_EPOCH,
		)
		.unwrap();

		{
			let mut corrupt = attestation_doc.clone();
			// Remove the end entity cert
			corrupt.cabundle.pop();

			let corrupt_cose_sign1 = CoseSign1::new::<Sha2>(
				&corrupt.to_binary(),
				&HeaderMap::new(),
				&private,
			)
			.unwrap();

			let corrupt_document1 = corrupt_cose_sign1.as_bytes(true).unwrap();
			let err_result = attestation_doc_from_der(
				&corrupt_document1,
				&root_cert[..],
				MOCK_SECONDS_SINCE_EPOCH,
			);

			match err_result {
				Err(AttestError::InvalidCertChain(
					webpki::Error::UnknownIssuer,
				)) => {}
				_ => panic!("{err_result:?}"),
			}
		}

		{
			let mut corrupt = attestation_doc.clone();
			// Remove the root certificate, causing the verification flow to
			// think the 2nd intermediate cert is the 1st
			corrupt.cabundle.remove(0);

			let corrupt_cose_sign1 = CoseSign1::new::<Sha2>(
				&corrupt.to_binary(),
				&HeaderMap::new(),
				&private,
			)
			.unwrap();

			let corrupt_document1 = corrupt_cose_sign1.as_bytes(true).unwrap();
			let err_result = attestation_doc_from_der(
				&corrupt_document1,
				&root_cert[..],
				MOCK_SECONDS_SINCE_EPOCH,
			);

			match err_result {
				Err(AttestError::InvalidCertChain(
					webpki::Error::UnknownIssuer,
				)) => {}
				_ => panic!("{err_result:?}"),
			}
		}

		{
			let valid = attestation_doc;
			// Don't pop anything, just want to sanity check that we get a
			// corrupt signature on the cose sign1 structure.

			let corrupt_cose_sign1 = CoseSign1::new::<Sha2>(
				&valid.to_binary(),
				&HeaderMap::new(),
				&private,
			)
			.unwrap();

			let corrupt_document1 = corrupt_cose_sign1.as_bytes(true).unwrap();
			let err_result = attestation_doc_from_der(
				&corrupt_document1,
				&root_cert[..],
				MOCK_SECONDS_SINCE_EPOCH,
			);

			match err_result {
				Err(AttestError::InvalidCOSESign1Signature) => {}
				_ => panic!("{err_result:?}"),
			}
		}
	}

	#[test]
	fn attestation_doc_from_der_corrupt_end_entity_certificate() {
		let (private, _) = generate_p384();
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		let mut attestation_doc = attestation_doc_from_der(
			MOCK_NSM_ATTESTATION_DOCUMENT,
			&root_cert[..],
			MOCK_SECONDS_SINCE_EPOCH,
		)
		.unwrap();

		// Corrupt the end entity certificate
		attestation_doc.certificate.pop();
		attestation_doc.certificate.push(0xff);

		let corrupt_cose_sign1 = CoseSign1::new::<Sha2>(
			&attestation_doc.to_binary(),
			&HeaderMap::new(),
			&private,
		)
		.unwrap();

		let corrupt_document1 = corrupt_cose_sign1.as_bytes(true).unwrap();
		let err_result = attestation_doc_from_der(
			&corrupt_document1,
			&root_cert[..],
			MOCK_SECONDS_SINCE_EPOCH,
		);

		match err_result {
			Err(AttestError::InvalidCertChain(
				webpki::Error::UnknownIssuer,
			)) => {}
			_ => panic!("{err_result:?}"),
		}
	}

	#[test]
	fn attestation_doc_from_der_bad_sign1_sig() {
		let root_cert = cert_from_pem(AWS_ROOT_CERT_PEM).unwrap();
		let (private, _) = generate_p384();
		let document =
			CoseSign1::from_bytes(MOCK_NSM_ATTESTATION_DOCUMENT).unwrap();

		let unprotected = document.get_unprotected();
		let (_protected, payload) =
			document.get_protected_and_payload::<Sha2>(None).unwrap();

		// Sign the document with a private key that isn't in the end entity
		// certificate

		let corrupt_document =
			CoseSign1::new::<Sha2>(&payload, unprotected, &private).unwrap();
		let err_result = attestation_doc_from_der(
			&corrupt_document.as_bytes(true).unwrap(),
			&root_cert[..],
			MOCK_SECONDS_SINCE_EPOCH,
		);

		match err_result {
			Err(AttestError::InvalidCOSESign1Signature) => {}
			_ => panic!("{err_result:?}"),
		}
	}

	#[test]
	fn verify_attestation_doc_against_user_input_works() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();
		// Accepts valid inputs
		assert!(
			verify_attestation_doc_against_user_input(
				&attestation_doc,
				&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT)
					.unwrap(),
				&qos_hex::decode(MOCK_PCR0).unwrap(),
				&qos_hex::decode(MOCK_PCR1).unwrap(),
				&qos_hex::decode(MOCK_PCR2).unwrap(),
				&qos_hex::decode(MOCK_PCR3).unwrap(),
			)
			.is_ok()
		);
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_invalid_user_data() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&[255; 32],
			&qos_hex::decode(MOCK_PCR0).unwrap(),
			&qos_hex::decode(MOCK_PCR1).unwrap(),
			&qos_hex::decode(MOCK_PCR2).unwrap(),
			&qos_hex::decode(MOCK_PCR3).unwrap(),
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentUserData { .. }));
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_some_nonce() {
		let mut attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		// Set the nonce to Some
		attestation_doc.nonce = Some(ByteBuf::default());

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT).unwrap(),
			&qos_hex::decode(MOCK_PCR0).unwrap(),
			&qos_hex::decode(MOCK_PCR1).unwrap(),
			&qos_hex::decode(MOCK_PCR2).unwrap(),
			&qos_hex::decode(MOCK_PCR3).unwrap(),
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::UnexpectedAttestationDocNonce));
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_invalid_pcr0() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT).unwrap(),
			&[255; 48],
			&qos_hex::decode(MOCK_PCR1).unwrap(),
			&qos_hex::decode(MOCK_PCR2).unwrap(),
			&qos_hex::decode(MOCK_PCR3).unwrap(),
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentPcr0 { .. }));
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_invalid_pcr1() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT).unwrap(),
			&qos_hex::decode(MOCK_PCR0).unwrap(),
			&[255; 48],
			&qos_hex::decode(MOCK_PCR2).unwrap(),
			&qos_hex::decode(MOCK_PCR3).unwrap(),
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentPcr1 { .. }));
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_invalid_pcr2() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT).unwrap(),
			&qos_hex::decode(MOCK_PCR0).unwrap(),
			&qos_hex::decode(MOCK_PCR1).unwrap(),
			&[255; 48],
			&qos_hex::decode(MOCK_PCR3).unwrap(),
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentPcr2 { .. }));
	}

	#[test]
	fn verify_attestation_doc_against_user_input_panics_invalid_pcr3() {
		let attestation_doc =
			unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
				.unwrap();

		let err = verify_attestation_doc_against_user_input(
			&attestation_doc,
			&qos_hex::decode(MOCK_USER_DATA_NSM_ATTESTATION_DOCUMENT).unwrap(),
			&qos_hex::decode(MOCK_PCR0).unwrap(),
			&qos_hex::decode(MOCK_PCR1).unwrap(),
			&qos_hex::decode(MOCK_PCR2).unwrap(),
			&[255; 48],
		)
		.unwrap_err();

		assert!(matches!(err, AttestError::DifferentPcr3 { .. }));
	}

	#[test]
	fn auth_commitments_hash_only_the_auth_id_and_manifest() {
		const MANIFEST_HASH: [u8; 32] = [1; 32];
		const KEY_ID_RECORD_HEX: &str = "a30002013831025820a1ad93f6046bca8fe3d09923824571137c4ab79696b234ba6d073fb2adbf66c4";
		let value = qos_hex::decode(KEY_ID_RECORD_HEX).unwrap();
		assert_eq!(SetupAuth::PCR_INDEX, 19);
		assert_eq!(LiveAuth::PCR_INDEX, 20);
		for (domain, pcr) in [
			(
				"qos-setup-auth-key-pcr-commitment-v1",
				expected_auth_commitment_pcr::<SetupAuth>(
					&MANIFEST_HASH,
					&value,
				),
			),
			(
				"qos-live-auth-key-pcr-commitment-v1",
				expected_auth_commitment_pcr::<LiveAuth>(
					&MANIFEST_HASH,
					&value,
				),
			),
		] {
			let preimage = format!(
				r#"{{"domain":"{domain}","ephemeralKeyId":"{KEY_ID_RECORD_HEX}","manifestHash":"{}"}}"#,
				qos_hex::encode(&MANIFEST_HASH),
			);
			let independent = Sha384::new()
				.chain_update([0u8; 48])
				.chain_update(Sha384::digest(preimage))
				.finalize()
				.to_vec();
			assert_eq!(pcr.unwrap().as_slice(), independent, "{domain}");
		}
	}

	// #[test]
	// fn attestation_doc_from_der_corrupt_root_certificate() {
	// 	let root_cert =
	// 		openssl::x509::X509::from_pem(AWS_ROOT_CERT_PEM).unwrap();

	// 	// Build a root certificate with no extensions;
	// 	let mut builder = openssl::x509::X509Builder::new().unwrap();
	// 	builder.set_subject_name(root_cert.subject_name()).unwrap();
	// 	builder.set_not_before(root_cert.not_before()).unwrap();
	// 	builder.set_not_after(root_cert.not_after()).unwrap();
	// 	builder.set_version(root_cert.version()).unwrap();
	// 	builder.set_serial_number(root_cert.serial_number()).unwrap();
	// 	builder.set_issuer_name(root_cert.issuer_name()).unwrap();
	// 	builder.set_subject_name(root_cert.subject_name()).unwrap();
	// 	builder.set_pubkey(&root_cert.public_key().unwrap()).unwrap();

	// 	let corrupt_root_cert = builder.build().to_der().unwrap();
	// 	let err_result = attestation_doc_from_der(
	// 		MOCK_NSM_ATTESTATION_DOCUMENT,
	// 		&corrupt_root_cert[..],
	// 		MOCK_SECONDS_SINCE_EPOCH,
	// 	);

	// 	match err_result {
	// 		Err(AttestError::WebPki(
	// 			webpki::Error::MissingOrMalformedExtensions,
	// 		)) => {}
	// 		_ => panic!("{:?}", err_result),
	// 	}
	// }
}
