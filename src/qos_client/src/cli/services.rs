use std::{
	collections::BTreeMap,
	fs::{self, File},
	io::{self, BufRead, BufReader, Write},
	mem,
	net::IpAddr,
	path::{Path, PathBuf},
};

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use borsh::BorshDeserialize;
use qos_core::protocol::{
	Hash256, QosHash,
	msg::{JsonBytes, ProtocolMsg, ProtocolMsgEncoding},
	services::{
		boot::{
			AnyKeyId, Approval, ApprovalV3, AttestedTargetError, BridgeConfig,
			DnsConfig, EnclaveMode, EnclaveV3, EphemeralKinds, KeyTableEntry,
			Manifest as ManifestV1, ManifestBuilder, ManifestBuilderError,
			ManifestEnvelope as ManifestEnvelopeV1, ManifestEnvelopeV0,
			ManifestEnvelopeV2, ManifestEnvelopeV3, ManifestSet,
			ManifestSetMemberV3, ManifestSetV3, ManifestV3, ManifestVersion,
			ManifestVersionV3, MemberPubKey, Namespace, NamespaceV3,
			NitroConfig, PatchSet, PivotConfig as PivotConfigV1, PivotConfigV3,
			QuorumMember, RestartPolicy, ShareSet, ShareSetMemberV3,
			ShareSetV3, Transport, VersionedManifest,
			VersionedManifestEnvelope, WorkloadName, WorkloadsV3,
			encrypt_to_attested_target,
		},
		genesis::{GenesisOutput, GenesisSet},
		key::EncryptedQuorumKey,
		provision::share_post_auth_record,
	},
};
use qos_crypto::{sha_256, sha_384, sha_512};
use qos_hex::base64url;
use qos_key_set::{
	CoseKey, OperatorKeyId, OperatorKeys, QuorumKeyId, SignedTarget,
	SigningKeyId, TypedKeyId,
	domain::{MANIFEST_APPROVAL, SHARE_APPROVAL, SHARE_POST},
	legacy::P256KeyId,
	seed::OperatorSeed,
};
use qos_nsm::{
	nitro::{
		AWS_ROOT_CERT_PEM, ManifestAttestationInput, attestation_doc_from_der,
		cert_from_pem, unsafe_attestation_doc_from_der,
		verify_attestation_doc_against_user_input,
	},
	types::NsmResponse,
};
use qos_p256::{P256Error, P256Pair, P256Public};
use zeroize::Zeroizing;

use super::DisplayType;
use crate::request;

const PUB_EXT: &str = "pub";
const GENESIS_ATTESTATION_DOC_FILE: &str = "genesis_attestation_doc";
const GENESIS_OUTPUT_FILE: &str = "genesis_output";
const MANIFEST_ENVELOPE: &str = "manifest_envelope";
const APPROVAL_EXT: &str = "approval";
const QUORUM_THRESHOLD_FILE: &str = "quorum_threshold";
const DR_WRAPPED_QUORUM_KEY: &str = "dr_wrapped_quorum_key";
const PCRS_PATH: &str = "aws-x86_64.pcrs";
const GENESIS_DR_ARTIFACTS: &str = "genesis_dr_artifacts";

const DANGEROUS_DEV_BOOT_MEMBER: &str = "DANGEROUS_DEV_BOOT_MEMBER";
const DANGEROUS_DEV_BOOT_NAMESPACE: &str =
	"DANGEROUS_DEV_BOOT_MEMBER_NAMESPACE";

#[cfg(not(feature = "smartcard"))]
pub(crate) const SMARTCARD_FEAT_DISABLED_MSG: &str = "The \"smartcard\" feature must be enabled to use YubiKey related functionality.";

const ENTER_PIN_PROMPT: &str = "Enter your pin: ";
const TAP_MSG: &str = "Tap your YubiKey";

type Manifest = ManifestV1;
type ManifestEnvelope = ManifestEnvelopeV1;
type PivotConfig = PivotConfigV1;

/// Client errors.
#[derive(Debug)]
pub enum Error {
	/// Failed to open a yubikey. Make sure only 1 yubikey is connected to the
	/// machine. Also try unplugging the yubikey to reset the PCSC session.
	#[cfg(feature = "smartcard")]
	OpenSingleYubiKey(yubikey::Error),
	/// Error'ed while tried to generate a key and cert for the signing slot.
	#[cfg(feature = "smartcard")]
	GenerateSign(crate::yubikey::YubiKeyError),
	/// Error'ed while tried to generate a key and cert for the encryption
	/// slot.
	#[cfg(feature = "smartcard")]
	GenerateEncrypt(crate::yubikey::YubiKeyError),
	/// General wrapper for yubikey error
	#[cfg(feature = "smartcard")]
	YubiKey(crate::yubikey::YubiKeyError),
	/// Error from qos p256.
	P256(qos_p256::P256Error),
	/// The public key read from the yubikey for the pair did not match what
	/// was expected.
	#[cfg(feature = "smartcard")]
	WrongPublicKey,
	/// An error trying to read a pin from the terminal
	#[allow(clippy::enum_variant_names)]
	#[cfg(feature = "smartcard")]
	PinEntryError(std::io::Error),
	/// Failed to read share
	ReadShare(String),
	/// Error while try to read the quorum public key.
	FailedToReadQuorumPublicKey(qos_p256::P256Error),
	/// Error trying to the read a file that is supposed to have a manifest.
	FailedToReadManifestFile(std::io::Error),
	/// Error deserializing manifest.
	FileDidNotHaveValidManifest,
	/// Error trying to read a file that is supposed to have a manifest
	/// envelope.
	FailedToReadManifestEnvelopeFile(std::io::Error),
	/// Error deserializing manifest envelope.
	FileDidNotHaveValidManifestEnvelope,
	/// Error trying to read a file that is supposed to contain attestation
	/// doc.
	FailedToReadAttestationDoc(std::io::Error),
	/// Error trying to read the ephemeral auth key or the key-forward target
	/// of a new node.
	FailedToReadKeyForwardTarget(std::io::Error),
	/// A key-forward target needs both `--ephemeral-auth-key-path` and
	/// `--key-forward-target-path`, and one or both are missing.
	MissingKeyForwardTargetPaths,
	/// Error trying to the read a file that is supposed to contain attestation
	/// approval.
	FailedToReadAttestationApproval(std::io::Error),
	/// Error deserializing manifest envelope.
	FileDidNotHaveValidAttestationApproval,
	/// Failed to read file that was supposed to contain Ephemeral Key wrapped
	/// share.
	FailedToReadEphWrappedShare(std::io::Error),
	FailedToRead {
		path: String,
		error: String,
	},
	/// Failed to write file.
	FailedToWrite {
		path: String,
		error: String,
	},
	/// Failed to decode some hex
	CouldNotDecodeHex(qos_hex::HexError),
	/// Failed to deserialize something from borsh or json
	Deserialize(String),
	FailedToReadDrKey(qos_p256::P256Error),
	QosAttest(String),
	/// Pivot file
	FailedToReadPivot(std::io::Error),
	/// Unexpected response from a request to the enclave - likely an error.
	UnexpectedProtocolMsgResponse(String),
	/// Could not read the file that should contain the encrypted quorum key.
	FailedToReadEncryptedQuorumKey,
	/// The contents of the file are not a valid encrypted quorum key struct.
	InvalidEncryptedQuorumKey,
	/// Signature could not be verified.
	InvalidSignature,
	/// Could not deterministically reproduce a signature.
	CouldNotReproduceSignature,
	/// Decryption did not result in the expected palintext.
	BadDecryption,
	/// The seed was read two different ways and the results did not match -
	/// most likely a bug with the code.
	#[allow(clippy::enum_variant_names)]
	ErrorReadingSeed,
	/// Given quorum key seed does not match the hash of the expected quorum
	/// key seed.
	SecretDoesNotMatch,
	/// The genesis output does not match the boot genesis request it is
	/// supposed to be based on.
	GenesisOutputDoesNotMatchRequest,
	/// v2 manifests cannot be represented in borsh.
	ManifestV2NotConvertibleToBorsh,
	/// v2 manifests do not support patch sets.
	ManifestV2DoesNotSupportPatchSet,
	/// V3 manifests do not support patch sets.
	ManifestV3DoesNotSupportPatchSet,
	/// v1/v0 manifests require patch sets.
	ManifestV1RequiresPatchSet,
	/// v1/v0 manifests do not support DNS resolver configuration.
	ManifestV1DoesNotSupportDnsConfig,
	/// Failed to construct a manifest from the supplied configuration.
	ManifestBuilder(ManifestBuilderError),
	/// The manifest schema is not supported by this client operation.
	UnsupportedManifestVersion,
	/// A v3 manifest envelope needs `--key-table-path`.
	MissingKeyTablePath,
	/// The manifest's `share_post_transport` is
	/// `hpkeP256EphP256`; post the share with
	/// `proxy-re-encrypt-share` and `post-share`.
	SharePostTransportNotMlKem1024,
	/// The manifest's `share_post_transport` is
	/// `hpkeMlKem1024EphMlDsa87`; post the share with
	/// `post-share-to-target`.
	SharePostTransportNotP256,
	/// The manifest's share post transport is weaker than
	/// `--min-share-post-transport`.
	SharePostTransportBelowMinimum,
	/// The attestation document has no `public_key` or `user_data`.
	AttestationDocMissingField,
	/// A `qos_key_set` key, target, or envelope check failed.
	KeySet(qos_key_set::Error),
	/// A value is not canonical base64url.
	Base64Url(qos_hex::base64url::Error),
	/// The attestation document's `user_data` is not the manifest hash.
	AttestationUserDataNotManifestHash,
	/// A `.pub` file is not an ML-DSA-87 key record.
	InvalidKeyRecordFile {
		/// The file's path.
		path: String,
		/// Why the key record was refused.
		error: qos_key_set::Error,
	},
	/// A v3 manifest transport flag is missing or names no known transport.
	InvalidTransportArg {
		/// The flag's name.
		flag: String,
		/// The value given, if any.
		value: Option<String>,
	},
	/// The pivot hash file does not hold a 32-byte hash.
	PivotHashNot256Bits,
	/// The operating system random generator failed to make a seed.
	FailedToGenerateSeed,
	/// The system clock reads before the Unix epoch, so attestation document
	/// certificates cannot be checked.
	SystemClockBeforeUnixEpoch,
	/// The PCR3 derived from the local PCR3 preimage file does not match the
	/// PCR3 committed to in the manifest.
	Pcr3PreimageDoesNotMatchManifest {
		/// Hex encoded PCR3 committed to in the manifest.
		manifest_pcr3: String,
		/// Hex encoded PCR3 derived from the local preimage file.
		file_pcr3: String,
	},
	/// The approvals directory holds fewer valid approvals than the manifest
	/// set threshold.
	NotEnoughApprovals {
		/// Number of valid approvals found.
		found: usize,
		/// The manifest set threshold.
		threshold: u32,
	},
	/// The manifest forwards the quorum key over ML-KEM-1024+P-384, but the new
	/// node's boot response carried no key-forward target.
	MissingKeyForwardTarget,
	/// The `quorum_threshold` file in this directory holds 0.
	ZeroThreshold(PathBuf),
	/// The directory does not hold exactly one `quorum_threshold` file.
	QuorumThresholdFileCount {
		/// The directory searched.
		dir: PathBuf,
		/// Number of `quorum_threshold` files found.
		found: usize,
	},
	/// The first line of this `quorum_threshold` file is not a base 10
	/// `u32`.
	InvalidQuorumThreshold(PathBuf),
	/// This PCR3 preimage file is empty.
	EmptyPcr3PreimageFile(PathBuf),
	/// An approval is from a member, named by alias, who is not in the
	/// manifest set.
	ApprovalMemberNotInManifestSet(String),
}

impl From<serde_json::Error> for Error {
	fn from(err: serde_json::Error) -> Self {
		Self::Deserialize(err.to_string())
	}
}

impl From<borsh::io::Error> for Error {
	fn from(err: borsh::io::Error) -> Self {
		Self::Deserialize(err.to_string())
	}
}

impl From<ManifestBuilderError> for Error {
	fn from(err: ManifestBuilderError) -> Self {
		Self::ManifestBuilder(err)
	}
}

#[cfg(feature = "smartcard")]
impl From<crate::yubikey::YubiKeyError> for Error {
	fn from(err: crate::yubikey::YubiKeyError) -> Self {
		Error::YubiKey(err)
	}
}

impl From<qos_key_set::Error> for Error {
	fn from(err: qos_key_set::Error) -> Self {
		Error::KeySet(err)
	}
}

impl From<qos_hex::base64url::Error> for Error {
	fn from(err: qos_hex::base64url::Error) -> Self {
		Error::Base64Url(err)
	}
}

impl From<AttestedTargetError> for Error {
	fn from(err: AttestedTargetError) -> Self {
		match err {
			AttestedTargetError::UserData => {
				Error::AttestationUserDataNotManifestHash
			}
			AttestedTargetError::KeySet(err) => Error::KeySet(err),
		}
	}
}

impl From<P256Error> for Error {
	fn from(err: P256Error) -> Self {
		Error::P256(err)
	}
}

impl From<qos_hex::HexError> for Error {
	fn from(err: qos_hex::HexError) -> Error {
		Error::CouldNotDecodeHex(err)
	}
}

impl From<qos_nsm::nitro::AttestError> for Error {
	fn from(err: qos_nsm::nitro::AttestError) -> Error {
		let msg = format!("{err:?}");
		Error::QosAttest(msg)
	}
}

/// Use a P256 key pair or Yubikey for signing operations.
pub enum PairOrYubi {
	/// Yubikey
	#[cfg(feature = "smartcard")]
	Yubi((yubikey::YubiKey, Zeroizing<Vec<u8>>)),
	/// P256 keypair
	Pair(P256Pair),
}

impl PairOrYubi {
	/// Create a P256 key pair or yubikey from the given inputs.
	///
	/// # Errors
	///
	/// Returns [`Error`] if the `YubiKey` cannot be opened, the PIN cannot
	/// be read, or the secret file is invalid.
	#[allow(clippy::missing_panics_doc)]
	pub fn from_inputs(
		yubikey_flag: bool,
		secret_path: Option<String>,
		maybe_pin_path: Option<String>,
	) -> Result<Self, Error> {
		let result = match (yubikey_flag, secret_path) {
			(true, None) => {
				#[cfg(feature = "smartcard")]
				{
					let yubi = crate::yubikey::open_single()?;

					let pin = if let Some(pin_path) = maybe_pin_path {
						pin_from_path(pin_path)
					} else {
						prompt_pin()?
					};

					PairOrYubi::Yubi((yubi, pin))
				}
				#[cfg(not(feature = "smartcard"))]
				{
					panic!("{TAP_MSG}");
				}
			}
			(false, Some(path)) => {
				let pair = P256Pair::from_hex_file(path)?;
				PairOrYubi::Pair(pair)
			}
			(false, None) => panic!("Need either yubikey flag or secret path"),
			(true, Some(_)) => {
				panic!("Cannot have both yubikey flag and secret path")
			}
		};

		Ok(result)
	}

	/// Sign the payload.
	///
	/// # Errors
	///
	/// Returns [`Error`] if signing fails.
	pub fn sign(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
		match self {
			#[cfg(feature = "smartcard")]
			Self::Yubi((yubi, pin)) => {
				println!("{TAP_MSG}");
				crate::yubikey::sign_data(yubi, data, pin).map_err(Into::into)
			}
			Self::Pair(pair) => pair.sign(data).map_err(Into::into),
		}
	}

	/// Decrypt the payload.
	///
	/// # Errors
	///
	/// Returns [`Error`] if decryption fails.
	pub fn decrypt(
		&mut self,
		payload: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		match self {
			#[cfg(feature = "smartcard")]
			Self::Yubi((yubi, pin)) => {
				println!("{TAP_MSG}");
				let shared_secret =
					crate::yubikey::shared_secret(yubi, payload, pin)?;
				let encrypt_pub = crate::yubikey::key_agree_public_key(yubi)?;
				let public = qos_p256::encrypt::P256EncryptPublic::from_bytes(
					&encrypt_pub,
				)?;

				public
					.decrypt_from_shared_secret(payload, &shared_secret)
					.map_err(Into::into)
			}
			Self::Pair(pair) => pair.decrypt(payload).map_err(Into::into),
		}
	}

	/// Get the public key in bytes.
	///
	/// # Errors
	///
	/// Returns [`Error`] if the public key cannot be read.
	pub fn public_key_bytes(&mut self) -> Result<Vec<u8>, Error> {
		match self {
			#[cfg(feature = "smartcard")]
			Self::Yubi((yubi, _)) => {
				crate::yubikey::pair_public_key(yubi).map_err(Into::into)
			}
			Self::Pair(pair) => Ok(pair.public_key().to_bytes()),
		}
	}
}

/// Generate a Setup Key for use in the Genesis ceremony.
///
/// # Errors
///
/// Errors if the key cannot be generated or either file cannot be written.
pub fn generate_file_key<P: AsRef<Path>>(
	master_secret_path: P,
	pub_key_path: P,
) -> Result<(), Error> {
	let share_key_pair = P256Pair::generate()?;

	// Write the personal key secret
	write_secret_with_msg(
		master_secret_path.as_ref(),
		&share_key_pair.to_master_seed_hex(),
		"Master Seed",
	)?;

	// Write the setup key public key
	write_with_msg(
		pub_key_path.as_ref(),
		&share_key_pair.public_key().to_hex_bytes(),
		"File Key Public",
	)?;
	Ok(())
}

#[cfg(feature = "smartcard")]
pub(crate) fn provision_yubikey<P: AsRef<Path>>(
	pub_path: P,
) -> Result<(), Error> {
	let mut yubikey =
		yubikey::YubiKey::open().map_err(Error::OpenSingleYubiKey)?;

	let pin = prompt_pin()?;

	let _sign_public_key_bytes = crate::yubikey::generate_signed_certificate(
		&mut yubikey,
		crate::yubikey::SIGNING_SLOT,
		&pin,
		yubikey::MgmKey::default(),
		yubikey::TouchPolicy::Always,
	)
	.map_err(Error::GenerateSign)?;

	let _encrypt_public_key_bytes =
		crate::yubikey::generate_signed_certificate(
			&mut yubikey,
			crate::yubikey::KEY_AGREEMENT_SLOT,
			&pin,
			yubikey::MgmKey::default(),
			yubikey::TouchPolicy::Always,
		)
		.map_err(Error::GenerateEncrypt)?;

	let public_key_bytes = crate::yubikey::pair_public_key(&mut yubikey)?;
	let public_key_hex = qos_hex::encode(&public_key_bytes);

	// Explicitly drop the yubikey to disconnect the PCSC session.
	drop(yubikey);

	write_with_msg(
		pub_path.as_ref(),
		public_key_hex.as_bytes(),
		"YubiKey encrypt+sign public key",
	)?;

	Ok(())
}

pub(crate) fn pin_from_path<P: AsRef<Path>>(path: P) -> Zeroizing<Vec<u8>> {
	let file = File::open(path).expect("Failed to open current pin path");
	let line = BufReader::new(file)
		.lines()
		.next()
		.expect("First line missing from current pin file")
		.expect("Error reading first line");
	Zeroizing::new(line.into_bytes())
}

#[cfg(feature = "smartcard")]
fn prompt_pin() -> Result<Zeroizing<Vec<u8>>, Error> {
	let pin = rpassword::prompt_password(ENTER_PIN_PROMPT)
		.map_err(Error::PinEntryError)?;
	Ok(Zeroizing::new(pin.into_bytes()))
}

/// Provision a yubikey from a pre-generated master seed.
///
/// # Errors
///
/// Returns [`Error`] if the `YubiKey` cannot be opened, the PIN cannot be
/// read, or provisioning fails.
#[cfg(feature = "smartcard")]
pub fn advanced_provision_yubikey<P: AsRef<Path>>(
	master_seed_path: P,
	maybe_pin_path: Option<String>,
) -> Result<(), Error> {
	let mut yubikey =
		yubikey::YubiKey::open().map_err(Error::OpenSingleYubiKey)?;

	let pin = if let Some(pin_path) = maybe_pin_path {
		pin_from_path(pin_path)
	} else {
		prompt_pin()?
	};

	let pair = P256Pair::from_hex_file(master_seed_path)?;

	let master_seed = pair.to_master_seed();
	let encrypt_secret = qos_p256::derive_secret(
		master_seed,
		qos_p256::P256_ENCRYPT_DERIVE_PATH,
	)?;
	let sign_secret =
		qos_p256::derive_secret(master_seed, qos_p256::P256_SIGN_DERIVE_PATH)?;

	crate::yubikey::import_key_and_generate_signed_certificate(
		&mut yubikey,
		&sign_secret[..],
		crate::yubikey::SIGNING_SLOT,
		&pin,
		yubikey::MgmKey::default(),
		yubikey::TouchPolicy::Always,
	)
	.map_err(Error::GenerateSign)?;

	crate::yubikey::import_key_and_generate_signed_certificate(
		&mut yubikey,
		&encrypt_secret[..],
		crate::yubikey::KEY_AGREEMENT_SLOT,
		&pin,
		yubikey::MgmKey::default(),
		yubikey::TouchPolicy::Always,
	)
	.map_err(Error::GenerateEncrypt)?;

	let public_key_bytes = crate::yubikey::pair_public_key(&mut yubikey)?;
	let other = pair.public_key().to_bytes();

	if public_key_bytes != other {
		return Err(Error::WrongPublicKey);
	}
	// Explicitly drop the yubikey to disconnect the PCSC session.
	drop(yubikey);

	Ok(())
}

pub(crate) struct BootGenesisArgs<'a, P: AsRef<Path>> {
	pub uri: &'a str,
	pub namespace_dir: P,
	pub share_set_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
	pub dr_key_path: Option<P>,
}

pub(crate) fn boot_genesis<P: AsRef<Path>>(
	BootGenesisArgs {
		uri,
		namespace_dir,
		share_set_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		dr_key_path,
	}: BootGenesisArgs<P>,
) -> Result<(), Error> {
	let genesis_set = get_genesis_set(&share_set_dir)?;
	let dr_key = if let Some(p) = dr_key_path {
		let public =
			P256Public::from_hex_file(p).map_err(Error::FailedToReadDrKey)?;
		Some(public.to_bytes())
	} else {
		None
	};

	let req = ProtocolMsg::BootGenesisRequest {
		set: genesis_set.clone(),
		dr_key: dr_key.clone(),
	};
	// Genesis is only supported on the canonical JSON wire encoding; there is
	// intentionally no legacy Borsh fallback here.
	let (cose_sign1, genesis_output) =
		match request::post_json(uri, &req).unwrap() {
			ProtocolMsg::BootGenesisResponse {
				nsm_response: NsmResponse::Attestation { document },
				genesis_output,
			} => (document, genesis_output),
			r => panic!("Unexpected response: {r:?}"),
		};
	if genesis_output.set != genesis_set || genesis_output.dr_key != dr_key {
		return Err(Error::GenesisOutputDoesNotMatchRequest);
	}
	let quorum_key =
		P256Public::from_bytes(&genesis_output.quorum_key).unwrap();
	let attestation_doc = extract_attestation_doc(
		&cose_sign1,
		unsafe_skip_attestation,
		None,
		None,
	)?;

	let qos_pcrs = extract_qos_pcrs(qos_release_dir_path);

	// Sanity check the genesis output
	assert!(
		genesis_set.members.len() == genesis_output.member_outputs.len(),
		"Output of genesis ceremony does not have same members as Genesis Set"
	);
	assert!(
		genesis_output.member_outputs.iter().all(|member_out| genesis_set
			.members
			.contains(&member_out.share_set_member)),
		"Output of genesis ceremony does not have same members as Genesis Set"
	);

	// Check the attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		let user_data = &genesis_output.qos_hash();
		verify_attestation_doc_against_user_input(
			&attestation_doc,
			user_data,
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path)?,
		)?;
	}

	let dr_artifacts = [
		("quorum_key_hash", &genesis_output.quorum_key_hash[..]),
		("test_message_ciphertext", &genesis_output.test_message_ciphertext),
		("test_message_signature", &genesis_output.test_message_signature),
		("test_message", &genesis_output.test_message),
	]
	.map(|(k, v)| format!("{k} {}", qos_hex::encode(v)))
	.join("\n");

	// Write the dr artifacts.
	let dr_artifacts_path = namespace_dir.as_ref().join(GENESIS_DR_ARTIFACTS);
	write_with_msg(
		&dr_artifacts_path,
		dr_artifacts.as_bytes(),
		"Genesis DR Artifacts",
	)?;

	// Write the attestation doc
	let attestation_doc_path =
		namespace_dir.as_ref().join(GENESIS_ATTESTATION_DOC_FILE);
	write_with_msg(
		&attestation_doc_path,
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	)?;

	// Write the genesis output
	let genesis_output_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);
	write_with_msg(
		&genesis_output_path,
		&borsh::to_vec(&*genesis_output).unwrap(),
		"`GenesisOutput`",
	)?;

	// Write the quorum public key
	let quorum_key_path = namespace_dir.as_ref().join("quorum_key.pub");
	write_with_msg(
		&quorum_key_path,
		&quorum_key.to_hex_bytes(),
		"quorum_key.pub",
	)?;

	if let Some(dr_wrapped_quorum_key) =
		genesis_output.dr_key_wrapped_quorum_key
	{
		let dr_wrapped_quorum_key_path =
			namespace_dir.as_ref().join(DR_WRAPPED_QUORUM_KEY);
		write_with_msg(
			&dr_wrapped_quorum_key_path,
			&dr_wrapped_quorum_key,
			"DR Wrapped Quorum Key",
		)?;
	}

	Ok(())
}

pub(crate) fn verify_genesis<P: AsRef<Path>>(
	namespace_dir: P,
	master_seed_path: P,
) -> Result<(), Error> {
	let genesis_output_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);
	let genesis_output = GenesisOutput::try_from_slice(
		&fs::read(&genesis_output_path).unwrap_or_else(|e| {
			panic!("verify_genesis: Could not read genesis output from {}: {e}", genesis_output_path.display())
		}),
	)
	.expect(
		"verify_genesis: Could not deserialize genesis output - check that qos_client and qos_core version line up",
	);

	let master_seed_path = master_seed_path.as_ref();
	let master_seed_hex = Zeroizing::new(
		fs::read_to_string(master_seed_path).unwrap_or_else(|e| {
			panic!(
				"verify_genesis: Could not read master seed from {}: {e}",
				master_seed_path.display()
			)
		}),
	);
	let pair = P256Pair::from_hex_file(master_seed_path).unwrap_or_else(|e| {
		panic!(
			"verify_genesis: Could not parse master seed from {}: {e:?}",
			master_seed_path.display()
		)
	});

	// sanity check our logic to read in master seed
	if pair.to_master_seed_hex().as_slice() != master_seed_hex.as_bytes() {
		return Err(Error::ErrorReadingSeed);
	}

	// check quorum_key_hash
	if sha_512(master_seed_hex.as_bytes()) != genesis_output.quorum_key_hash {
		return Err(Error::SecretDoesNotMatch);
	}
	println!("Quorum key hash is correct");

	// check test_message_signature
	if let Err(_e) = pair.public_key().verify(
		&genesis_output.test_message,
		&genesis_output.test_message_signature,
	) {
		return Err(Error::InvalidSignature);
	}
	println!("Quorum key signature over test message successfully verifies");
	let expected_signature = pair.sign(&genesis_output.test_message)?;
	if expected_signature != genesis_output.test_message_signature {
		return Err(Error::CouldNotReproduceSignature);
	}
	println!(
		"Quorum key signature over test message was deterministically reproduced"
	);

	// check test_message_ciphertext
	let plaintext = pair.decrypt(&genesis_output.test_message_ciphertext)?;
	if plaintext[..] != genesis_output.test_message {
		return Err(Error::BadDecryption);
	}
	println!("Successfully decrypted test message ciphertext");

	println!("verify-genesis successful");

	Ok(())
}

pub(crate) struct AfterGenesisArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub share_path: P,
	pub alias: String,
	pub namespace_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
	pub validation_time_override: Option<u64>,
}

pub(crate) fn after_genesis<P: AsRef<Path>>(
	AfterGenesisArgs {
		mut pair,
		share_path,
		alias,
		namespace_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		validation_time_override,
	}: AfterGenesisArgs<P>,
) -> Result<(), Error> {
	let attestation_doc_path =
		namespace_dir.as_ref().join(GENESIS_ATTESTATION_DOC_FILE);
	let genesis_set_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);

	// Get the PCRs for QOS so we can verify
	let qos_pcrs = extract_qos_pcrs(&qos_release_dir_path);

	// Read in the attestation doc from the genesis directory
	let cose_sign1 = fs::read(&attestation_doc_path).unwrap_or_else(|e| {
		panic!(
			"after_genesis: Could not read attestation doc from {}: {e}",
			attestation_doc_path.display()
		)
	});
	let attestation_doc = extract_attestation_doc(
		&cose_sign1,
		unsafe_skip_attestation,
		validation_time_override,
		None,
	)?;

	// Read in the genesis output from the genesis directory
	let genesis_output = GenesisOutput::try_from_slice(
		&fs::read(&genesis_set_path).unwrap_or_else(|e| {
			panic!(
				"after_genesis: Could not read genesis output from {}: {e}",
				genesis_set_path.display()
			)
		}),
	)
	.expect("after_genesis: Could not deserialize the genesis output");

	// Check the attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		let user_data = &genesis_output.qos_hash();
		verify_attestation_doc_against_user_input(
			&attestation_doc,
			user_data,
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path)?,
		)?;
	}

	// Get the members specific output based on alias & setup key
	let share_key_public = pair.public_key_bytes()?;
	let member_output = genesis_output
		.member_outputs
		.iter()
		.find(|m| {
			m.share_set_member.pub_key == share_key_public
				&& m.share_set_member.alias == alias
		})
		.expect("Could not find a member output associated with the setup key");

	// Make sure we can decrypt the Share with the Personal Key
	let plaintext_share =
		pair.decrypt(&member_output.encrypted_quorum_key_share)?;

	assert_eq!(
		sha_512(&plaintext_share),
		member_output.share_hash,
		"Expected share hash do not match the actual share hash"
	);

	drop(plaintext_share);

	// Store the encrypted share
	write_with_msg(
		share_path.as_ref(),
		&member_output.encrypted_quorum_key_share,
		"Encrypted Quorum Share",
	)?;

	Ok(())
}

pub(crate) struct GenerateManifestArgs<P: AsRef<Path>> {
	pub nonce: u32,
	pub namespace: String,
	pub restart_policy: RestartPolicy,
	pub pivot_hash_path: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub share_set_dir: P,
	pub manifest_set_dir: P,
	pub patch_set_dir: Option<P>,
	pub quorum_key_path: P,
	pub manifest_path: P,
	pub pivot_args: Vec<String>,
	pub bridge_config: Vec<BridgeConfig>,
	pub dns_resolvers: Option<Vec<IpAddr>>,
	pub debug_mode: bool,
}

pub(crate) fn generate_manifest<P: AsRef<Path>>(
	args: GenerateManifestArgs<P>,
) -> Result<(), Error> {
	let GenerateManifestArgs {
		nonce,
		namespace,
		pivot_hash_path,
		restart_policy,
		qos_release_dir_path,
		pcr3_preimage_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		quorum_key_path,
		manifest_path,
		pivot_args,
		bridge_config,
		dns_resolvers,
		debug_mode,
	} = args;

	if dns_resolvers.is_some() {
		return Err(Error::ManifestV1DoesNotSupportDnsConfig);
	}

	let nitro_config =
		extract_nitro_config(qos_release_dir_path, pcr3_preimage_path)?;
	let pivot_hash = extract_pivot_hash(pivot_hash_path)?;

	// Get manifest set keys & threshold
	let manifest_set = get_manifest_set(manifest_set_dir)?;
	// Get share set keys & threshold
	let share_set = get_share_set(share_set_dir)?;
	let Some(patch_set_dir) = patch_set_dir else {
		return Err(Error::ManifestV1RequiresPatchSet);
	};
	let patch_set = get_patch_set(patch_set_dir)?;
	// Get quorum key from namespaces dir
	let quorum_key = P256Public::from_hex_file(&quorum_key_path)
		.map_err(Error::FailedToReadQuorumPublicKey)?;

	let manifest = ManifestBuilder::new()
		.with_version(ManifestVersion::V1)
		.namespace(Namespace {
			name: namespace,
			nonce,
			quorum_key: quorum_key.to_bytes(),
		})
		.pivot_hash(pivot_hash)
		.restart_policy(restart_policy)
		.pivot_args(pivot_args)
		.bridge_config(bridge_config)
		.debug_mode(debug_mode)
		.manifest_set(manifest_set)
		.share_set(share_set)
		.patch_set(patch_set)
		.enclave(nitro_config)
		.build()?;
	write_with_msg(
		manifest_path.as_ref(),
		&manifest.to_storage_vec().expect("failed to serialize manifest"),
		"Manifest",
	)?;

	Ok(())
}

pub(crate) fn generate_manifest_v2<P: AsRef<Path>>(
	args: GenerateManifestArgs<P>,
) -> Result<(), Error> {
	let GenerateManifestArgs {
		nonce,
		namespace,
		pivot_hash_path,
		restart_policy,
		qos_release_dir_path,
		pcr3_preimage_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		quorum_key_path,
		manifest_path,
		pivot_args,
		bridge_config,
		dns_resolvers,
		debug_mode,
	} = args;

	if patch_set_dir.is_some() {
		return Err(Error::ManifestV2DoesNotSupportPatchSet);
	}

	let nitro_config =
		extract_nitro_config(qos_release_dir_path, pcr3_preimage_path)?;
	let pivot_hash = extract_pivot_hash(pivot_hash_path)?;
	let manifest_set = get_manifest_set(manifest_set_dir)?;
	let share_set = get_share_set(share_set_dir)?;
	let quorum_key = P256Public::from_hex_file(&quorum_key_path)
		.map_err(Error::FailedToReadQuorumPublicKey)?;

	let manifest = ManifestBuilder::new()
		.with_version(ManifestVersion::V2)
		.namespace(Namespace {
			name: namespace,
			nonce,
			quorum_key: quorum_key.to_bytes(),
		})
		.pivot_hash(pivot_hash)
		.restart_policy(restart_policy)
		.pivot_args(pivot_args)
		.bridge_config(bridge_config)
		.debug_mode(debug_mode)
		.manifest_set(manifest_set)
		.share_set(share_set)
		.enclave(nitro_config);
	let manifest = match dns_resolvers {
		Some(resolvers) => manifest.dns(DnsConfig { resolvers }),
		None => manifest,
	}
	.build()?;

	write_with_msg(
		manifest_path.as_ref(),
		&qos_json::to_vec(&manifest).expect("failed to serialize manifest"),
		"Manifest",
	)?;

	Ok(())
}

fn extract_nitro_config<P: AsRef<Path>>(
	qos_release_dir_path: P,
	pcr3_preimage_path: P,
) -> Result<NitroConfig, Error> {
	let pcr3 = extract_pcr3(pcr3_preimage_path)?;
	let QosPcrs { pcr0, pcr1, pcr2 } = extract_qos_pcrs(&qos_release_dir_path);

	Ok(NitroConfig {
		pcr0,
		pcr1,
		pcr2,
		pcr3,
		qos_commit: String::new(),
		aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
	})
}

pub(crate) struct ApproveManifestArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub manifest_path: P,
	pub manifest_approvals_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub pivot_hash_path: P,
	pub quorum_key_path: P,
	pub manifest_set_dir: P,
	pub share_set_dir: P,
	pub patch_set_dir: Option<P>,
	pub alias: String,
	pub unsafe_auto_confirm: bool,
}

pub(crate) fn approve_manifest<P: AsRef<Path>>(
	args: ApproveManifestArgs<P>,
) -> Result<(), Error> {
	let ApproveManifestArgs {
		mut pair,
		manifest_path,
		manifest_approvals_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		pivot_hash_path,
		quorum_key_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		alias,
		unsafe_auto_confirm,
	} = args;

	let manifest = read_manifest_compat(&manifest_path)?;
	let quorum_key = P256Public::from_hex_file(&quorum_key_path)
		.map_err(Error::FailedToReadQuorumPublicKey)?;
	let patch_set = match (&manifest, patch_set_dir) {
		(VersionedManifest::V3(_), _) => {
			return Err(Error::UnsupportedManifestVersion);
		}
		(VersionedManifest::V2(_), Some(_)) => {
			return Err(Error::ManifestV2DoesNotSupportPatchSet);
		}
		(VersionedManifest::V2(_), None) => None,
		(_, Some(patch_set_dir)) => Some(get_patch_set(patch_set_dir)?),
		(_, None) => return Err(Error::ManifestV1RequiresPatchSet),
	};

	if !approve_manifest_programmatic_verifications(
		&manifest,
		&get_manifest_set(manifest_set_dir)?,
		&get_share_set(share_set_dir)?,
		patch_set.as_ref(),
		&extract_nitro_config(qos_release_dir_path, pcr3_preimage_path)?,
		&extract_pivot_hash(pivot_hash_path)?,
		&quorum_key,
	) {
		eprintln!("Exiting early without approving manifest");
		std::process::exit(1);
	}

	if !unsafe_auto_confirm {
		let stdin = io::stdin();
		let stdin_locked = stdin.lock();
		let mut prompter =
			Prompter { reader: stdin_locked, writer: io::stdout() };
		if !approve_manifest_human_verifications(&manifest, &mut prompter) {
			eprintln!("Exiting early without approving manifest");
			std::process::exit(1);
		}
		drop(prompter);
	}

	let approval = Approval {
		signature: pair.sign(&manifest.manifest_hash())?,
		member: QuorumMember {
			pub_key: pair.public_key_bytes()?,
			alias: alias.clone(),
		},
	};

	let approval_path = manifest_approvals_dir.as_ref().join(format!(
		"{}-{}-{}.{}",
		alias,
		manifest.namespace_name().replace('/', "-"),
		manifest.namespace_nonce(),
		APPROVAL_EXT
	));
	// v3 approvals written before they had their own file name may share
	// this path.
	let refuse = |error: String| Error::FailedToWrite {
		path: approval_path.display().to_string(),
		error,
	};
	match fs::read(&approval_path) {
		Ok(bytes)
			if serde_json::from_slice::<serde_json::Value>(&bytes)
				.is_ok_and(|approval| is_v3_approval(&approval)) =>
		{
			return Err(refuse(
				"the file holds a v3 approval; move it or use another \
					approvals directory"
					.to_string(),
			));
		}
		Ok(_) => {}
		Err(e) if e.kind() == io::ErrorKind::NotFound => {}
		Err(e) => {
			return Err(refuse(format!(
				"cannot check the existing file for a v3 approval: {e}"
			)));
		}
	}
	write_with_msg(
		&approval_path,
		&serde_json::to_vec(&approval)?,
		"Manifest Approval",
	)?;

	drop(pair);

	Ok(())
}

fn approve_manifest_programmatic_verifications(
	manifest: &VersionedManifest,
	manifest_set: &ManifestSet,
	share_set: &ShareSet,
	patch_set: Option<&PatchSet>,
	nitro_config: &NitroConfig,
	pivot_hash: &[u8],
	quorum_key: &P256Public,
) -> bool {
	// Verify manifest set composition
	if manifest.manifest_set() != Some(manifest_set) {
		eprintln!("Manifest Set composition does not match");
		return false;
	}

	// Verify share set composition
	if manifest.share_set() != Some(share_set) {
		eprintln!("Share Set composition does not match");
		return false;
	}

	// Verify share set composition
	match manifest {
		VersionedManifest::V2(_) => {}
		VersionedManifest::V1(manifest) => {
			if Some(&manifest.patch_set) != patch_set {
				eprintln!("Patch Set composition does not match");
				return false;
			}
		}
		VersionedManifest::V0(manifest) => {
			if Some(&manifest.patch_set) != patch_set {
				eprintln!("Patch Set composition does not match");
				return false;
			}
		}
		_ => {
			eprintln!("Manifest version is not supported");
			return false;
		}
	}

	// Verify pcrs 0, 1, 2, 3.
	if manifest.enclave() != nitro_config {
		eprintln!("Nitro configuration does not match");
		return false;
	}

	// Verify the pivot could be built deterministically
	if manifest.pivot_hash().as_slice() != pivot_hash {
		eprintln!("Pivot hash does not match");
		return false;
	}

	// Verify the intended Quorum Key is being used
	if manifest
		.namespace()
		.is_none_or(|namespace| namespace.quorum_key != quorum_key.to_bytes())
	{
		eprintln!("Quorum public key does not match");
		return false;
	}

	true
}

fn approve_manifest_human_verifications<R, W>(
	manifest: &VersionedManifest,
	prompter: &mut Prompter<R, W>,
) -> bool
where
	R: BufRead,
	W: Write,
{
	// Check the manifest schema version
	{
		let prompt = format!(
			"Is this the correct manifest schema version: {}? (y/n)",
			manifest.version_label()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace name
	{
		let prompt = format!(
			"Is this the correct namespace name: {}? (y/n)",
			manifest.namespace_name()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace nonce
	{
		let prompt = format!(
			"Is this the correct namespace nonce: {}? (y/n)",
			manifest.namespace_nonce()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	if let Some(name) = manifest.workload_name()
		&& !prompter.prompt_is_yes(&format!(
			"Is this the correct workload name: {name}? (y/n)"
		)) {
		return false;
	}

	// Check pivot restart policy
	{
		let prompt = format!(
			"Is this the correct pivot restart policy: {:?}? (y/n)",
			manifest.restart()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check pivot arguments
	{
		let prompt = format!(
			"Are these the correct pivot args:\n{:?}?\n(y/n)",
			manifest.args()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	{
		let prompt = if let VersionedManifest::V3(v3) = manifest {
			let mode = match v3.enclave.mode() {
				EnclaveMode::Attested => "attested",
				EnclaveMode::Debug => "debug",
			};
			format!("Is this the correct enclave mode: {mode}? (y/n)")
		} else {
			format!(
				"Is this the correct pivot debug mode: {}? (y/n)",
				manifest.debug_mode()
			)
		};
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	{
		let scope = if matches!(manifest, VersionedManifest::V3(_)) {
			"enclave"
		} else {
			"pivot"
		};
		let prompt = format!(
			"Is this the correct {scope} bridge configuration:\n{:?}?\n(y/n)",
			manifest.bridge_config()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check DNS resolvers for manifests that support DNS configuration
	if matches!(manifest, VersionedManifest::V2(_) | VersionedManifest::V3(_)) {
		let prompt = match manifest.dns_config() {
			None =>
				"Is this the correct DNS configuration: absent? (y/n)".to_string(),
			Some(dns) if dns.resolvers.is_empty() =>
				"Is this the correct DNS configuration: configured with no resolvers? (y/n)"
					.to_string(),
			Some(dns) => format!(
				"Are these the correct DNS resolvers:\n{:?}?\n(y/n)",
				dns.resolvers
			),
		};
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	true
}

pub(crate) fn generate_manifest_envelope<P: AsRef<Path>>(
	manifest_approvals_dir: P,
	manifest_path: P,
	maybe_manifest_envelope_path: Option<String>,
	maybe_key_table_path: Option<String>,
) -> Result<(), Error> {
	let manifest = read_manifest_compat(&manifest_path)?;
	let manifest_hash = manifest.manifest_hash();
	let manifest_set_approvals = manifest
		.manifest_set()
		.map(|set| find_approvals(&manifest_approvals_dir, &manifest_hash, set))
		.transpose()?
		.unwrap_or_default();

	// Create manifest envelope
	let manifest_envelope = match manifest {
		VersionedManifest::V2(manifest) => {
			VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
				manifest_set_approvals,
				manifest,
				share_set_approvals: vec![],
			})
		}
		VersionedManifest::V1(manifest) => {
			VersionedManifestEnvelope::V1(ManifestEnvelopeV1 {
				manifest_set_approvals,
				manifest,
				share_set_approvals: vec![],
			})
		}
		VersionedManifest::V0(manifest) => {
			VersionedManifestEnvelope::V0(ManifestEnvelopeV0 {
				manifest_set_approvals,
				manifest,
				share_set_approvals: vec![],
			})
		}
		VersionedManifest::V3(manifest) => {
			let key_table_path =
				maybe_key_table_path.ok_or(Error::MissingKeyTablePath)?;
			let key_table = read_file_string(Path::new(&key_table_path))?;
			let mut envelope = ManifestEnvelopeV3 {
				manifest_set_approvals: find_approvals_v3(
					&manifest_approvals_dir,
				)?,
				manifest,
				key_table: serde_json::from_str(&key_table)?,
				share_set_approvals: vec![],
			};
			if let Err(e) = envelope.retain_valid_approvals() {
				eprintln!("Error with approvals: {e:?}");
				std::process::exit(1);
			}
			VersionedManifestEnvelope::V3(envelope)
		}
		_ => return Err(Error::UnsupportedManifestVersion),
	};

	if let Err(e) = manifest_envelope.check_approvals() {
		eprintln!("Error with approvals: {e:?}");
		std::process::exit(1);
	}

	let path = maybe_manifest_envelope_path.map_or_else(
		|| manifest_approvals_dir.as_ref().join(MANIFEST_ENVELOPE),
		PathBuf::from,
	);
	write_with_msg(
		&path,
		&manifest_envelope
			.to_storage_vec()
			.expect("Failed to serialize manifest envelope"),
		"Manifest Envelope",
	)?;

	Ok(())
}

pub(crate) fn boot_key_fwd<P: AsRef<Path>>(
	uri: &str,
	manifest_envelope_path: P,
	pivot_path: P,
	attestation_doc_path: P,
	key_forward_target_paths: Option<(String, String)>,
) -> Result<(), Error> {
	let pivot =
		fs::read(pivot_path.as_ref()).map_err(Error::FailedToReadPivot)?;
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let ml_kem =
		manifest_envelope.transports().1 == (Transport::MlKem1024P384 {});
	if ml_kem && key_forward_target_paths.is_none() {
		return Err(Error::MissingKeyForwardTargetPaths);
	}
	let encodings = manifest_envelope_protocol_encodings(&manifest_envelope);

	let req = ProtocolMsg::BootKeyForwardRequest {
		manifest_envelope: Box::new(manifest_envelope),
		pivot,
	};
	let (cose_sign1, auth_key_and_target) =
		post_request_with_encoding_fallback(uri, &req, encodings, |resp| {
			match resp {
				ProtocolMsg::BootKeyForwardResponse {
					nsm_response: NsmResponse::Attestation { document },
				} => Ok((document, None)),
				ProtocolMsg::BootKeyForwardAuthResponse {
					nsm_response: NsmResponse::Attestation { document },
					ephemeral_auth_key,
					target,
				} => Ok((document, target.map(|t| (ephemeral_auth_key, t)))),
				r => Err(format!("{r:?}")),
			}
		})
		.map_err(Error::UnexpectedProtocolMsgResponse)?;
	let auth_key_and_target =
		match (auth_key_and_target, key_forward_target_paths) {
			(None, _) if ml_kem => return Err(Error::MissingKeyForwardTarget),
			(None, _) => None,
			(Some(key_and_target), Some(paths)) => {
				Some((key_and_target, paths))
			}
			(Some(_), None) => return Err(Error::MissingKeyForwardTargetPaths),
		};

	write_with_msg(
		attestation_doc_path.as_ref(),
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	)?;
	if let Some(((auth_key, target), (auth_key_path, target_path))) =
		auth_key_and_target
	{
		write_with_msg(
			auth_key_path.as_ref(),
			auth_key.as_bytes(),
			"Ephemeral Auth Key",
		)?;
		write_with_msg(
			target_path.as_ref(),
			target.as_bytes(),
			"Key Forward Target",
		)?;
	}

	Ok(())
}

pub(crate) fn export_key<P: AsRef<Path>>(
	uri: &str,
	manifest_envelope_path: P,
	attestation_doc_path: P,
	encrypted_quorum_key_path: P,
	key_forward_target_paths: Option<(String, String)>,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let encodings = manifest_envelope_protocol_encodings(&manifest_envelope);
	let cose_sign1_attestation_doc = fs::read(attestation_doc_path.as_ref())
		.map_err(Error::FailedToReadAttestationDoc)?;
	let req = match key_forward_target_paths {
		Some((auth_key_path, target_path)) => {
			ProtocolMsg::ExportKeyToTargetRequest {
				manifest_envelope: Box::new(manifest_envelope),
				cose_sign1_attestation_doc,
				ephemeral_auth_key: fs::read_to_string(auth_key_path)
					.map_err(Error::FailedToReadKeyForwardTarget)?,
				target: fs::read_to_string(target_path)
					.map_err(Error::FailedToReadKeyForwardTarget)?,
			}
		}
		None => ProtocolMsg::ExportKeyRequest {
			manifest_envelope: Box::new(manifest_envelope),
			cose_sign1_attestation_doc,
		},
	};

	let encrypted_quorum_key =
		post_request_with_encoding_fallback(uri, &req, encodings, |resp| {
			match resp {
				ProtocolMsg::ExportKeyResponse {
					encrypted_quorum_key,
					signature,
				} => Ok(EncryptedQuorumKey { encrypted_quorum_key, signature }),
				r => Err(format!("{r:?}")),
			}
		})
		.map_err(Error::UnexpectedProtocolMsgResponse)?;

	write_with_msg(
		encrypted_quorum_key_path.as_ref(),
		&serde_json::to_vec(&encrypted_quorum_key).expect("valid borsh. qed."),
		"Encrypted Quorum Key",
	)?;

	Ok(())
}

fn post_request_with_encoding_fallback<T, F>(
	uri: &str,
	req: &ProtocolMsg,
	encodings: &[ProtocolMsgEncoding],
	parse: F,
) -> Result<T, String>
where
	F: Fn(ProtocolMsg) -> Result<T, String>,
{
	let mut errors = vec![];

	for &encoding in encodings {
		match post_request_with_encoding(uri, req, encoding) {
			Ok(resp) => match parse(resp) {
				Ok(value) => return Ok(value),
				Err(err) => errors
					.push(format!("{encoding:?}: unexpected response {err}")),
			},
			Err(err) => errors.push(format!("{encoding:?}: {err}")),
		}
	}

	Err(errors.join("; "))
}

fn post_request_with_encoding(
	uri: &str,
	req: &ProtocolMsg,
	encoding: ProtocolMsgEncoding,
) -> Result<ProtocolMsg, String> {
	match encoding {
		ProtocolMsgEncoding::Borsh => request::post_borsh(uri, req),
		ProtocolMsgEncoding::Json => request::post_json(uri, req),
	}
}

fn manifest_envelope_protocol_encodings(
	manifest_envelope: &VersionedManifestEnvelope,
) -> &'static [ProtocolMsgEncoding] {
	match manifest_envelope {
		VersionedManifestEnvelope::V3(_) | VersionedManifestEnvelope::V2(_) => {
			&[ProtocolMsgEncoding::Json]
		}
		VersionedManifestEnvelope::V1(_) | VersionedManifestEnvelope::V0(_) => {
			&[ProtocolMsgEncoding::Borsh, ProtocolMsgEncoding::Json]
		}
	}
}

pub(crate) fn inject_key<P: AsRef<Path>>(
	uri: &str,
	encrypted_quorum_key_path: P,
) -> Result<(), Error> {
	let encrypted_quorum_key: EncryptedQuorumKey = {
		let bytes = std::fs::read(encrypted_quorum_key_path)
			.map_err(|_| Error::FailedToReadEncryptedQuorumKey)?;
		serde_json::from_slice(&bytes)
			.map_err(|_| Error::InvalidEncryptedQuorumKey)?
	};

	let req = ProtocolMsg::InjectKeyRequest {
		encrypted_quorum_key: encrypted_quorum_key.encrypted_quorum_key,
		signature: encrypted_quorum_key.signature,
	};

	match request::post(uri, &req).unwrap() {
		ProtocolMsg::InjectKeyResponse => println!("Successful key injection!"),
		r => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
	}

	Ok(())
}

pub(crate) struct BootStandardArgs<P: AsRef<Path>> {
	pub uri: String,
	pub pivot_path: P,
	pub manifest_envelope_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
	pub validation_time_override: Option<u64>,
	pub unsafe_attestation_root_cert_path: Option<String>,
}

fn boot_standard_attestation_doc_with_fallback(
	uri: &str,
	manifest_envelope: VersionedManifestEnvelope,
	pivot: Vec<u8>,
) -> Result<Vec<u8>, Error> {
	let req = ProtocolMsg::BootStandardJsonEnvelopeRequest {
		manifest_envelope: Box::new(JsonBytes::new(manifest_envelope)),
		pivot,
	};
	if let Ok(
		ProtocolMsg::BootStandardResponse {
			nsm_response: NsmResponse::Attestation { document },
		}
		| ProtocolMsg::BootStandardAuthResponse {
			nsm_response: NsmResponse::Attestation { document },
			..
		},
	) = request::post_borsh(uri, &req)
	{
		return Ok(document);
	}

	let ProtocolMsg::BootStandardJsonEnvelopeRequest {
		manifest_envelope,
		pivot,
	} = req
	else {
		unreachable!(
			"request was constructed as BootStandardJsonEnvelopeRequest"
		)
	};
	let req = ProtocolMsg::BootStandardRequest {
		manifest_envelope: Box::new(manifest_envelope.into_inner()),
		pivot,
	};
	match request::post_borsh(uri, &req) {
		Ok(ProtocolMsg::BootStandardResponse {
			nsm_response: NsmResponse::Attestation { document },
		}) => Ok(document),
		Ok(r) => Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}"))),
		Err(err) => Err(Error::UnexpectedProtocolMsgResponse(err)),
	}
}

pub(crate) fn boot_standard<P: AsRef<Path>>(
	BootStandardArgs {
		uri,
		pivot_path,
		manifest_envelope_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		validation_time_override,
		unsafe_attestation_root_cert_path,
	}: BootStandardArgs<P>,
) -> Result<(), Error> {
	// Read in pivot binary
	let pivot =
		fs::read(pivot_path.as_ref()).map_err(Error::FailedToReadPivot)?;

	// Create manifest envelope
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let enclave = manifest_envelope.enclave().clone();
	let manifest_hash = manifest_envelope.manifest_hash();
	let kinds = EphemeralKinds::of(&manifest_envelope);

	// Broadcast boot standard instruction and extract the attestation doc from
	// the response.
	let cose_sign1 = boot_standard_attestation_doc_with_fallback(
		&uri,
		manifest_envelope,
		pivot,
	)?;

	let attestation_doc = extract_attestation_doc(
		&cose_sign1,
		unsafe_skip_attestation,
		validation_time_override,
		unsafe_attestation_root_cert_path,
	)?;

	// Verify attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		verify_setup(
			kinds,
			&attestation_doc,
			&find_pcr3(&pcr3_preimage_path)?,
			&enclave,
			&manifest_hash,
		)?;

		let public_key = attestation_doc
			.public_key
			.ok_or(Error::AttestationDocMissingField)?;
		let (p256_key, _) = kinds.split_public_key(&public_key);
		if kinds != EphemeralKinds::Hybrid {
			P256Public::from_bytes(p256_key)?;
		}
	}

	Ok(())
}

pub(crate) fn get_attestation_doc<P: AsRef<Path>>(
	uri: &str,
	attestation_doc_path: P,
	manifest_envelope_path: P,
) -> Result<(), Error> {
	let (cose_sign1, manifest_envelope) = match request::post(
		uri,
		&ProtocolMsg::LiveAttestationDocRequest,
	) {
		Ok(
			ProtocolMsg::LiveAttestationDocResponse {
				nsm_response: NsmResponse::Attestation { document },
				manifest_envelope: Some(manifest_envelope),
			}
			| ProtocolMsg::LiveAttestationDocAuthResponse {
				nsm_response: NsmResponse::Attestation { document },
				manifest_envelope: Some(manifest_envelope),
				..
			},
		) => (document, manifest_envelope),
		Ok(
			ProtocolMsg::LiveAttestationDocResponse {
				manifest_envelope: None,
				..
			}
			| ProtocolMsg::LiveAttestationDocAuthResponse {
				manifest_envelope: None,
				..
			},
		) => {
			return Err(Error::UnexpectedProtocolMsgResponse(
				"ManifestEnvelope does not exist in enclave - likely waiting for boot instruction".to_string(),
			));
		}
		Ok(r) => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
		Err(e) => return Err(Error::UnexpectedProtocolMsgResponse(e)),
	};

	write_with_msg(
		attestation_doc_path.as_ref(),
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	)?;
	write_with_msg(
		manifest_envelope_path.as_ref(),
		&serde_json::to_vec(&manifest_envelope)?,
		"Manifest envelope",
	)?;
	Ok(())
}

pub(crate) struct ProxyReEncryptShareArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub share_path: P,
	pub attestation_doc_path: P,
	pub approval_path: P,
	pub eph_wrapped_share_path: P,
	pub pcr3_preimage_path: P,
	pub manifest_envelope_path: P,
	pub manifest_set_dir: P,
	pub alias: String,
	pub unsafe_skip_attestation: bool,
	pub unsafe_eph_path_override: Option<String>,
	pub unsafe_auto_confirm: bool,
	pub min_share_post_transport: Transport,
}

// Verifications in this focus around ensuring
// - the intended manifest is being used
// - the manifest set approved the manifest and is the correct set
// - the enclave belongs to the intended organization (and not an attackers
//   organization)
pub(crate) fn proxy_re_encrypt_share<P: AsRef<Path>>(
	ProxyReEncryptShareArgs {
		mut pair,
		share_path,
		attestation_doc_path,
		approval_path,
		eph_wrapped_share_path,
		pcr3_preimage_path,
		manifest_set_dir,
		manifest_envelope_path,
		alias,
		unsafe_skip_attestation,
		unsafe_eph_path_override,
		unsafe_auto_confirm,
		min_share_post_transport,
	}: ProxyReEncryptShareArgs<P>,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(&manifest_envelope_path)?;
	if manifest_envelope.transports().0 != (Transport::P256 {}) {
		return Err(Error::SharePostTransportNotP256);
	}
	if min_share_post_transport == (Transport::MlKem1024P384 {}) {
		return Err(Error::SharePostTransportBelowMinimum);
	}
	let attestation_doc =
		read_attestation_doc(&attestation_doc_path, unsafe_skip_attestation)?;
	let encrypted_share = std::fs::read(share_path)
		.map_err(|e| Error::ReadShare(e.to_string()))?;

	let pcr3_preimage = find_pcr3(&pcr3_preimage_path)?;
	let kinds = EphemeralKinds::of(&manifest_envelope);
	let manifest_hash = manifest_envelope.manifest_hash();

	// Verify the attestation doc matches up with the pcrs in the manifest
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		verify_setup(
			kinds,
			&attestation_doc,
			&pcr3_preimage,
			manifest_envelope.enclave(),
			&manifest_hash,
		)?;
	}

	// Pull out the ephemeral key or use the override
	let eph_pub: P256Public = if let Some(ref eph_path) =
		unsafe_eph_path_override
	{
		P256Pair::from_hex_file(eph_path)
			.unwrap_or_else(|e| panic!("proxy_re_encrypt_share: Could not read ephemeral key from {eph_path:?}: {e:?}"))
			.public_key()
	} else {
		let public_key = attestation_doc
			.public_key
			.ok_or(Error::AttestationDocMissingField)?;
		P256Public::from_bytes(kinds.split_public_key(&public_key).0)?
	};

	let member = QuorumMember { pub_key: pair.public_key_bytes()?, alias };

	if !proxy_re_encrypt_share_verifications(
		&manifest_envelope,
		&member,
		&manifest_set_dir,
		&pcr3_preimage,
		unsafe_auto_confirm,
	)? {
		eprintln!("Exiting early without re-encrypting / approving");
		std::process::exit(1);
	}

	let share = {
		let plaintext_share = &pair
			.decrypt(&encrypted_share)
			.expect("Failed to decrypt share with personal key.");
		eph_pub.encrypt(plaintext_share).expect("Envelope encryption error")
	};

	let approval = serde_json::to_vec(&Approval {
		signature: pair.sign(&manifest_hash).expect("Failed to sign"),
		member,
	})
	.expect("Could not serialize Approval");

	write_with_msg(approval_path.as_ref(), &approval, "Share Set Approval")?;

	write_with_msg(
		eph_wrapped_share_path.as_ref(),
		&share,
		"Ephemeral key wrapped share",
	)?;

	drop(pair);

	Ok(())
}

/// Check that `member` is in a v3 manifest's share set, or run the legacy
/// checks for an older manifest.
fn proxy_re_encrypt_share_verifications<P: AsRef<Path>>(
	manifest_envelope: &VersionedManifestEnvelope,
	member: &QuorumMember,
	manifest_set_dir: P,
	pcr3_preimage: &str,
	unsafe_auto_confirm: bool,
) -> Result<bool, Error> {
	if let VersionedManifestEnvelope::V3(envelope) = manifest_envelope {
		let member = ShareSetMemberV3 {
			alias: member.alias.clone(),
			key_id: ShareHolder::P256(P256Public::from_bytes(&member.pub_key)?)
				.member_id(),
		};
		return post_share_to_target_verifications(
			envelope,
			&member,
			manifest_set_dir,
			pcr3_preimage,
			unsafe_auto_confirm,
		);
	}
	if !proxy_re_encrypt_share_programmatic_verifications(
		manifest_envelope,
		&get_manifest_set(manifest_set_dir)?,
		member,
	) {
		return Ok(false);
	}
	if unsafe_auto_confirm {
		return Ok(true);
	}
	let stdin = io::stdin();
	let mut prompter = Prompter { reader: stdin.lock(), writer: io::stdout() };
	Ok(proxy_re_encrypt_share_human_verifications(
		manifest_envelope,
		pcr3_preimage,
		&mut prompter,
	))
}

fn proxy_re_encrypt_share_programmatic_verifications(
	manifest_envelope: &VersionedManifestEnvelope,
	manifest_set: &ManifestSet,
	member: &QuorumMember,
) -> bool {
	let manifest = manifest_envelope.clone().manifest();

	if let Err(e) = manifest_envelope.check_approvals() {
		eprintln!("Manifest envelope did not have valid approvals: {e:?}");
		return false;
	}

	if manifest.manifest_set() != Some(manifest_set) {
		eprintln!(
			"Manifest's manifest set does not match locally found Manifest Set"
		);
		return false;
	}

	if !manifest.share_set().is_some_and(|set| set.members.contains(member)) {
		eprintln!(
			"The provided share set key and alias are not part of the Share Set"
		);
		return false;
	}

	true
}

fn proxy_re_encrypt_share_human_verifications<R, W>(
	manifest_envelope: &VersionedManifestEnvelope,
	pcr3_preimage: &str,
	prompter: &mut Prompter<R, W>,
) -> bool
where
	R: BufRead,
	W: Write,
{
	let manifest = manifest_envelope.clone().manifest();

	// Check the namespace name
	{
		let prompt = format!(
			"Is this the correct namespace name: {}? (y/n)",
			manifest.namespace_name()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace nonce
	{
		let prompt = format!(
			"Is this the correct namespace nonce: {}? (y/n)",
			manifest.namespace_nonce()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check that the IAM role is correct
	{
		let prompt = format!(
			"Does this AWS IAM role belong to the intended organization: {pcr3_preimage}? (y/n)"
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	{
		let mut approvers = manifest_envelope
			.manifest_set_approvals()
			.unwrap_or_default()
			.iter()
			.cloned()
			.map(|m| m.member.alias)
			.map(|a| format!("\talias: {a}"))
			.collect::<Vec<_>>();
		approvers.sort();
		let approvers = approvers.join("\n");

		let prompt = format!(
			"The following manifest set members approved:\n{approvers}\nIs this ok? (y/n)"
		);

		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	true
}

pub(crate) fn post_share<P: AsRef<Path>>(
	uri: &str,
	eph_wrapped_share_path: P,
	approval_path: P,
) -> Result<(), Error> {
	// Get the ephemeral key wrapped share
	let share = fs::read(eph_wrapped_share_path)
		.map_err(Error::FailedToReadEphWrappedShare)?;
	let approval = read_attestation_approval(&approval_path)?;

	let req = ProtocolMsg::ProvisionRequest { share, approval };
	let is_reconstructed = match request::post(uri, &req).unwrap() {
		ProtocolMsg::ProvisionResponse { reconstructed } => reconstructed,
		r => panic!("Unexpected response: {r:?}"),
	};

	if is_reconstructed {
		println!("The quorum key has been reconstructed.");
	} else {
		println!("The quorum key has *not* been reconstructed.");
	}

	Ok(())
}

/// Generate an operator seed file at `seed_path` and write the operator's
/// ML-DSA-87 auth key as a CBOR COSE key record to `pub_path`, for the key
/// table of v3 manifests.
pub(crate) fn generate_operator_seed<P: AsRef<Path>>(
	seed_path: P,
	pub_path: P,
) -> Result<(), Error> {
	use std::fmt::Write as _;

	let mut seed = Zeroizing::new([0u8; 32]);
	getrandom::fill(&mut *seed).map_err(|_| Error::FailedToGenerateSeed)?;
	let mut contents = Zeroizing::new(String::with_capacity(
		"op-seed-v1:".len() + 2 * seed.len() + 1,
	));
	contents.push_str("op-seed-v1:");
	for b in seed.iter() {
		write!(contents, "{b:02x}").expect("writing to a String cannot fail");
	}
	contents.push('\n');
	let operator = OperatorSeed::from_file_contents(&contents)
		.and_then(OperatorKeys::from_seed)?;
	write_secret_with_msg(
		seed_path.as_ref(),
		contents.as_bytes(),
		"Operator Seed",
	)?;
	write_with_msg(
		pub_path.as_ref(),
		&operator.auth_key().to_cbor(),
		"Operator Auth Key",
	)?;
	println!("Operator auth key id: {}", operator.auth_key().id());
	Ok(())
}

fn local_signing_key_id<Id: SigningKeyId>(
	path: &Path,
	record: Vec<u8>,
	table: Option<&mut BTreeMap<String, KeyTableEntry>>,
) -> Result<Id, Error> {
	let id = CoseKey::from_cbor(&record)
		.and_then(|key| Id::try_from(key.key_id()))
		.map_err(|error| Error::InvalidKeyRecordFile {
			path: path.display().to_string(),
			error,
		})?;
	if let Some(table) = table {
		let key_id = *id.key_id();
		table.insert(
			qos_hex::base64url::encode(key_id.digest()),
			KeyTableEntry::CoseKey { id: key_id, key: record },
		);
	}
	Ok(id)
}

fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
	fs::read(path).map_err(|e| Error::FailedToRead {
		path: path.display().to_string(),
		error: e.to_string(),
	})
}

fn read_file_string(path: &Path) -> Result<String, Error> {
	fs::read_to_string(path).map_err(|e| Error::FailedToRead {
		path: path.display().to_string(),
		error: e.to_string(),
	})
}

/// A `.pub` file's key: a binary key record or a hex P-256 public key.
enum PubFile {
	KeyRecord(Vec<u8>),
	P256(P256Public),
}

fn read_pub_file(path: &Path) -> Result<PubFile, Error> {
	// A key record is a CBOR map, whose first byte is never valid UTF-8.
	match String::from_utf8(read_file(path)?) {
		Err(record) => Ok(PubFile::KeyRecord(record.into_bytes())),
		Ok(hex) => Ok(PubFile::P256(P256Public::from_bytes(
			&qos_hex::decode(hex.trim())?,
		)?)),
	}
}

/// A set directory's `.pub` files by alias, sorted by alias.
fn find_pub_files<P: AsRef<Path>>(dir: P) -> Vec<(String, PathBuf)> {
	let mut files: Vec<_> = find_file_paths(&dir)
		.into_iter()
		.filter_map(|path| {
			let file_name = split_file_name(&path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}
			Some((file_name.into_iter().next()?, path))
		})
		.collect();
	files.sort();
	files
}

fn read_manifest_set<P: AsRef<Path>>(
	dir: P,
	mut table: Option<&mut BTreeMap<String, KeyTableEntry>>,
) -> Result<ManifestSetV3, Error> {
	let members = find_pub_files(&dir)
		.into_iter()
		.map(|(alias, path)| {
			let key_id = local_signing_key_id(
				&path,
				read_file(&path)?,
				table.as_deref_mut(),
			)?;
			Ok(ManifestSetMemberV3 { alias, key_id })
		})
		.collect::<Result<_, Error>>()?;
	Ok(ManifestSetV3 { threshold: nonzero_threshold(&dir)?, members })
}

pub(crate) struct ManifestV3Inputs<P: AsRef<Path>> {
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub pivot_hash_path: P,
	pub quorum_key_path: P,
	pub manifest_set_dir: P,
	pub share_set_dir: P,
}

/// The v3 sets, quorum key, enclave and pivot hash read from local files,
/// with the key table of the ML-DSA-87 keys and the legacy P-256 quorum key
/// among them.
struct LocalManifestV3 {
	quorum_key: AnyKeyId<QuorumKeyId>,
	manifest_set: ManifestSetV3,
	share_set: ShareSetV3,
	enclave: NitroConfig,
	pivot_hash: [u8; 32],
	key_table: Vec<KeyTableEntry>,
}

impl<P: AsRef<Path>> ManifestV3Inputs<P> {
	fn read(self) -> Result<LocalManifestV3, Error> {
		let mut table = BTreeMap::new();
		let quorum_path = self.quorum_key_path.as_ref();
		let quorum_key = match read_pub_file(quorum_path)? {
			PubFile::KeyRecord(bytes) => AnyKeyId::MlDsa87(
				local_signing_key_id(quorum_path, bytes, Some(&mut table))?,
			),
			PubFile::P256(public) => {
				let id = P256KeyId::from_public_key(&public);
				table.insert(
					qos_hex::base64url::encode(id.key_id().digest()),
					KeyTableEntry::P256LegacyKey {
						id: *id.key_id(),
						key: public.to_bytes(),
					},
				);
				AnyKeyId::P256(id)
			}
		};

		let manifest_set =
			read_manifest_set(&self.manifest_set_dir, Some(&mut table))?;

		let members = find_pub_files(&self.share_set_dir)
			.into_iter()
			.map(|(alias, path)| {
				let key_id = match read_pub_file(&path)? {
					PubFile::KeyRecord(bytes) => AnyKeyId::MlDsa87(
						local_signing_key_id(&path, bytes, Some(&mut table))?,
					),
					PubFile::P256(public) => {
						AnyKeyId::P256(P256KeyId::from_public_key(&public))
					}
				};
				Ok(ShareSetMemberV3 { alias, key_id })
			})
			.collect::<Result<_, Error>>()?;
		let share_set = ShareSetV3 {
			threshold: nonzero_threshold(&self.share_set_dir)?,
			members,
		};

		Ok(LocalManifestV3 {
			quorum_key,
			manifest_set,
			share_set,
			enclave: extract_nitro_config(
				self.qos_release_dir_path,
				self.pcr3_preimage_path,
			)?,
			pivot_hash: extract_pivot_hash(self.pivot_hash_path)?,
			key_table: table.into_values().collect(),
		})
	}
}

pub(crate) struct GenerateManifestV3Args<P: AsRef<Path>> {
	pub args: GenerateManifestArgs<P>,
	pub share_post_transport: Transport,
	pub key_forward_transport: Transport,
	pub key_table_path: P,
}

pub(crate) fn generate_manifest_v3<P: AsRef<Path>>(
	GenerateManifestV3Args {
		args,
		share_post_transport,
		key_forward_transport,
		key_table_path,
	}: GenerateManifestV3Args<P>,
) -> Result<(), Error> {
	if args.patch_set_dir.is_some() {
		return Err(Error::ManifestV3DoesNotSupportPatchSet);
	}
	let local = ManifestV3Inputs {
		qos_release_dir_path: args.qos_release_dir_path,
		pcr3_preimage_path: args.pcr3_preimage_path,
		pivot_hash_path: args.pivot_hash_path,
		quorum_key_path: args.quorum_key_path,
		manifest_set_dir: args.manifest_set_dir,
		share_set_dir: args.share_set_dir,
	}
	.read()?;
	let manifest = ManifestV3 {
		version: ManifestVersionV3::V3,
		namespace: NamespaceV3 {
			name: args.namespace,
			nonce: args.nonce,
			quorum_key: local.quorum_key,
		},
		workloads: WorkloadsV3::single_pivot(
			WorkloadName::pivot(),
			PivotConfigV3 {
				hash: local.pivot_hash,
				restart: args.restart_policy,
				args: args.pivot_args,
				env: None,
			},
		),
		bridge_config: args.bridge_config,
		manifest_set: local.manifest_set,
		share_set: local.share_set,
		share_post_transport,
		key_forward_transport,
		enclave: EnclaveV3::new(
			if args.debug_mode {
				EnclaveMode::Debug
			} else {
				EnclaveMode::Attested
			},
			local.enclave,
		)
		.map_err(|error| Error::Deserialize(error.to_owned()))?,
		dns: args.dns_resolvers.map(|resolvers| DnsConfig { resolvers }),
		app_keys: vec![],
	};

	write_with_msg(
		args.manifest_path.as_ref(),
		&qos_json::to_vec(&manifest)?,
		"Manifest",
	)?;
	write_with_msg(
		key_table_path.as_ref(),
		&qos_json::to_vec(&local.key_table)?,
		"Key Table",
	)?;
	Ok(())
}

pub(crate) struct ApproveManifestV3Args<P: AsRef<Path>> {
	pub operator_seed_path: P,
	pub manifest_path: P,
	pub manifest_approvals_dir: P,
	pub inputs: ManifestV3Inputs<P>,
	pub alias: String,
	pub unsafe_auto_confirm: bool,
}

/// Check a v3 manifest against the local sets, quorum key, enclave and pivot
/// hash, and sign it with the operator's ML-DSA-87 auth key.
pub(crate) fn approve_manifest_v3<P: AsRef<Path>>(
	args: ApproveManifestV3Args<P>,
) -> Result<(), Error> {
	let versioned = read_manifest_compat(&args.manifest_path)?;
	let VersionedManifest::V3(manifest) = &versioned else {
		return Err(Error::UnsupportedManifestVersion);
	};
	let operator = OperatorSeed::from_file(&args.operator_seed_path)
		.and_then(OperatorKeys::from_seed)?;
	let member = ManifestSetMemberV3 {
		alias: args.alias,
		key_id: operator.auth_key().id(),
	};
	let local = args.inputs.read()?;

	let mismatches = [
		(manifest.namespace.quorum_key != local.quorum_key, "quorum key"),
		(manifest.manifest_set != local.manifest_set, "manifest set"),
		(manifest.share_set != local.share_set, "share set"),
		(manifest.enclave.nitro_config() != &local.enclave, "enclave config"),
		(manifest.workloads.pivot().hash != local.pivot_hash, "pivot hash"),
		(!manifest.manifest_set.members.contains(&member), "approver"),
	];
	for (_, what) in mismatches.iter().filter(|(mismatch, _)| *mismatch) {
		eprintln!("The manifest's {what} does not match the local {what}");
	}
	if mismatches.iter().any(|(mismatch, _)| *mismatch) {
		eprintln!("Exiting early without approving manifest");
		std::process::exit(1);
	}

	if !args.unsafe_auto_confirm {
		let stdin = io::stdin();
		let mut prompter =
			Prompter { reader: stdin.lock(), writer: io::stdout() };
		let transports = [
			format!(
				"Is this the correct share post transport: {:?}? (y/n)",
				manifest.share_post_transport
			),
			format!(
				"Is this the correct key forward transport: {:?}? (y/n)",
				manifest.key_forward_transport
			),
		];
		if !approve_manifest_human_verifications(&versioned, &mut prompter)
			|| !transports.iter().all(|p| prompter.prompt_is_yes(p))
		{
			eprintln!("Exiting early without approving manifest");
			std::process::exit(1);
		}
	}

	let approval = ApprovalV3 {
		signature: operator
			.sign(MANIFEST_APPROVAL, &manifest.manifest_hash())?,
		member,
	};
	let approval_path = args.manifest_approvals_dir.as_ref().join(format!(
		"{}-{}-{}.v3.{}",
		approval.member.alias,
		manifest.namespace.name.replace('/', "-"),
		manifest.namespace.nonce,
		APPROVAL_EXT
	));
	write_with_msg(
		&approval_path,
		&serde_json::to_vec(&approval)?,
		"Manifest Approval",
	)?;
	Ok(())
}

fn find_approvals_v3<P: AsRef<Path>>(dir: P) -> Result<Vec<ApprovalV3>, Error> {
	let mut approvals: Vec<ApprovalV3> = read_approval_files(dir, |b| {
		let approval: serde_json::Value = serde_json::from_slice(b)?;
		if !is_v3_approval(&approval) {
			serde_json::from_value::<Approval>(approval)?;
			return Ok(None);
		}
		serde_json::from_value(approval).map(Some)
	})?
	.into_iter()
	.flatten()
	.collect();
	approvals.sort_by(|a, b| a.member.alias.cmp(&b.member.alias));
	Ok(approvals)
}

pub(crate) struct PostShareToTargetArgs<P: AsRef<Path>> {
	pub uri: String,
	pub pair: PairOrYubi,
	pub share_path: P,
	pub manifest_envelope_path: P,
	pub pcr3_preimage_path: P,
	pub manifest_set_dir: P,
	pub alias: String,
	pub operator_seed_path: Option<String>,
	pub unsafe_skip_attestation: bool,
	pub unsafe_auto_confirm: bool,
	pub validation_time_override: Option<u64>,
	pub unsafe_attestation_root_cert_path: Option<String>,
}

/// Post the operator's share to the one-time target the enclave issues them,
/// for a v3 manifest whose `share_post_transport` is
/// `hpkeMlKem1024EphMlDsa87`.
pub(crate) fn post_share_to_target<P: AsRef<Path>>(
	PostShareToTargetArgs {
		uri,
		mut pair,
		share_path,
		manifest_envelope_path,
		pcr3_preimage_path,
		manifest_set_dir,
		alias,
		operator_seed_path,
		unsafe_skip_attestation,
		unsafe_auto_confirm,
		validation_time_override,
		unsafe_attestation_root_cert_path,
	}: PostShareToTargetArgs<P>,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(&manifest_envelope_path)?;
	let kinds = EphemeralKinds::of(&manifest_envelope);
	let VersionedManifestEnvelope::V3(envelope) = manifest_envelope else {
		return Err(Error::UnsupportedManifestVersion);
	};
	let manifest = &envelope.manifest;
	if manifest.share_post_transport != (Transport::MlKem1024P384 {}) {
		return Err(Error::SharePostTransportNotMlKem1024);
	}
	let holder = share_holder(operator_seed_path.as_deref(), &mut pair)?;
	let member_id = holder.member_id();
	let pcr3_preimage = find_pcr3(&pcr3_preimage_path)?;
	if !post_share_to_target_verifications(
		&envelope,
		&ShareSetMemberV3 { alias, key_id: member_id },
		&manifest_set_dir,
		&pcr3_preimage,
		unsafe_auto_confirm,
	)? {
		eprintln!("Exiting early without posting the share");
		std::process::exit(1);
	}

	let (document, ephemeral_auth_key, target) =
		fetch_share_target(&uri, &member_id)?;

	let manifest_hash = manifest.manifest_hash();
	let attestation_doc = extract_attestation_doc(
		&document,
		unsafe_skip_attestation,
		validation_time_override,
		unsafe_attestation_root_cert_path,
	)?;
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		verify_setup(
			kinds,
			&attestation_doc,
			&pcr3_preimage,
			manifest.enclave.nitro_config(),
			&manifest_hash,
		)?;
	}
	let (Some(public_key), Some(user_data)) =
		(attestation_doc.public_key, attestation_doc.user_data)
	else {
		return Err(Error::AttestationDocMissingField);
	};

	let encrypted_share =
		fs::read(share_path).map_err(|e| Error::ReadShare(e.to_string()))?;
	let target = SignedTarget::from_cbor(&base64url::decode(&target)?)?;
	let envelope = encrypt_to_attested_target(
		kinds.split_public_key(&public_key).1,
		&user_data,
		&base64url::decode(&ephemeral_auth_key)?,
		&target,
		SHARE_POST,
		&manifest_hash,
		&pair.decrypt(&encrypted_share)?,
	)?;
	let envelope = base64url::encode(&envelope.to_cbor());

	let (member_key, signature) = sign_share_post(
		&holder,
		&mut pair,
		&share_post_auth_record(&manifest_hash, &target, &envelope),
	)?;
	let request = ProtocolMsg::SharePostAuthRequest {
		member: member_id.to_string(),
		envelope,
		member_key,
		signature,
	};
	match request::post_json(&uri, &request) {
		Ok(ProtocolMsg::ProvisionResponse { reconstructed: true }) => {
			println!("The quorum key has been reconstructed.");
		}
		Ok(ProtocolMsg::ProvisionResponse { reconstructed: false }) => {
			println!("The quorum key has *not* been reconstructed.");
		}
		Ok(r) => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
		Err(e) => return Err(Error::UnexpectedProtocolMsgResponse(e)),
	}
	Ok(())
}

/// The share-set member that posts a share: the P-256 key of the pair, or
/// the ML-DSA-87 operator keys from an operator seed.
enum ShareHolder {
	P256(P256Public),
	MlDsa87(OperatorKeys),
}

impl ShareHolder {
	fn member_id(&self) -> AnyKeyId<OperatorKeyId> {
		match self {
			Self::P256(public) => {
				AnyKeyId::P256(P256KeyId::from_public_key(public))
			}
			Self::MlDsa87(operator) => {
				AnyKeyId::MlDsa87(operator.auth_key().id())
			}
		}
	}
}

/// The ML-DSA-87 operator keys from `operator_seed_path`, when given,
/// otherwise the P-256 key id of `pair`.
fn share_holder(
	operator_seed_path: Option<&str>,
	pair: &mut PairOrYubi,
) -> Result<ShareHolder, Error> {
	let Some(path) = operator_seed_path else {
		let key = pair.public_key_bytes()?;
		return Ok(ShareHolder::P256(P256Public::from_bytes(&key)?));
	};
	OperatorSeed::from_file(path)
		.and_then(OperatorKeys::from_seed)
		.map(ShareHolder::MlDsa87)
		.map_err(Error::from)
}

/// Request `member`'s share target: the setup attestation document, the
/// auth key as a base64url CBOR COSE key and the signed target.
fn fetch_share_target(
	uri: &str,
	member: &AnyKeyId<OperatorKeyId>,
) -> Result<(Vec<u8>, String, String), Error> {
	let request =
		ProtocolMsg::ShareTargetRequest { member: member.to_string() };
	match request::post_json(uri, &request) {
		Ok(ProtocolMsg::ShareTargetResponse {
			nsm_response: NsmResponse::Attestation { document },
			ephemeral_auth_key,
			target,
		}) => Ok((document, ephemeral_auth_key, target)),
		Ok(r) => Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}"))),
		Err(e) => Err(Error::UnexpectedProtocolMsgResponse(e)),
	}
}

/// The share-set member's public key and signature over a share post
/// `record`: with the ML-DSA-87 operator key of `holder`, otherwise with
/// the P-256 key of `pair`.
fn sign_share_post(
	holder: &ShareHolder,
	pair: &mut PairOrYubi,
	record: &str,
) -> Result<(String, String), Error> {
	Ok(match holder {
		ShareHolder::MlDsa87(operator) => (
			base64url::encode(&operator.auth_key().to_cbor()),
			base64url::encode(
				&operator.sign(SHARE_APPROVAL, record.as_bytes())?.to_cbor(),
			),
		),
		ShareHolder::P256(public) => (
			qos_hex::encode(&public.to_bytes()),
			qos_hex::encode(&pair.sign(record.as_bytes())?),
		),
	})
}

fn post_share_to_target_verifications<P: AsRef<Path>>(
	envelope: &ManifestEnvelopeV3,
	member: &ShareSetMemberV3,
	manifest_set_dir: P,
	pcr3_preimage: &str,
	unsafe_auto_confirm: bool,
) -> Result<bool, Error> {
	let manifest = &envelope.manifest;
	let local = read_manifest_set(&manifest_set_dir, None)?;
	if let Err(e) = envelope.check_approvals() {
		eprintln!("Manifest envelope did not have valid approvals: {e:?}");
		return Ok(false);
	}
	if manifest.manifest_set != local {
		eprintln!(
			"Manifest's manifest set does not match locally found Manifest Set"
		);
		return Ok(false);
	}
	if !manifest.share_set.members.contains(member) {
		eprintln!(
			"The provided share set key and alias are not part of the Share Set"
		);
		return Ok(false);
	}
	if unsafe_auto_confirm {
		return Ok(true);
	}

	let mut approvers: Vec<_> = envelope
		.manifest_set_approvals
		.iter()
		.map(|a| format!("\talias: {}", a.member.alias))
		.collect();
	approvers.sort();
	let stdin = io::stdin();
	let mut prompter = Prompter { reader: stdin.lock(), writer: io::stdout() };
	Ok([
		format!("Is this the correct namespace name: {}?", manifest.namespace.name),
		format!(
			"Is this the correct namespace nonce: {}?",
			manifest.namespace.nonce
		),
		format!(
			"Does this AWS IAM role belong to the intended organization: {pcr3_preimage}?"
		),
		format!(
			"The following manifest set members approved:\n{}\nIs this ok?",
			approvers.join("\n")
		),
	]
	.iter()
	.all(|prompt| prompter.prompt_is_yes(&format!("{prompt} (y/n)"))))
}

#[cfg(feature = "smartcard")]
pub(crate) fn yubikey_sign(hex_payload: &str) -> Result<(), Error> {
	let bytes = qos_hex::decode(hex_payload)?;

	let mut pair = PairOrYubi::from_inputs(true, None, None)?;
	let signature_bytes = pair.sign(&bytes)?;
	let signature = qos_hex::encode(&signature_bytes);

	println!("{signature}");

	Ok(())
}

#[cfg(feature = "smartcard")]
pub(crate) fn yubikey_public() -> Result<(), Error> {
	let mut yubi = crate::yubikey::open_single()?;
	let public = crate::yubikey::pair_public_key(&mut yubi)?;

	let hex = qos_hex::encode(&public);
	println!("{hex}");

	Ok(())
}

pub(crate) fn p256_verify<P: AsRef<Path>>(
	payload_path: P,
	signature_path: P,
	pub_path: P,
) -> Result<(), Error> {
	let payload = fs::read(payload_path)?;
	let public = P256Public::from_hex_file(pub_path)?;
	let signature_bytes = {
		let signature_hex = fs::read_to_string(signature_path)?;

		let signature_hex = signature_hex.trim();
		qos_hex::decode(signature_hex)?
	};

	if let Err(e) = public.verify(&payload, &signature_bytes) {
		println!("Signature not valid: {e:?}");
		Err(e.into())
	} else {
		println!("Valid signature!");
		Ok(())
	}
}

pub(crate) fn p256_sign<P: AsRef<Path>>(
	payload_path: &str,
	signature_path: P,
	master_seed_path: P,
) -> Result<(), Error> {
	let payload = fs::read(payload_path)?;
	let pair = P256Pair::from_hex_file(master_seed_path)?;

	let signature = {
		let signature = pair.sign(&payload)?;
		qos_hex::encode(&signature)
	};
	write_with_msg(
		signature_path.as_ref(),
		signature.as_bytes(),
		"p256 signature",
	)?;

	Ok(())
}

pub(crate) fn p256_asymmetric_encrypt<P: AsRef<Path>>(
	plaintext_path: P,
	ciphertext_path: P,
	pub_path: P,
) -> Result<(), Error> {
	let public = P256Public::from_hex_file(pub_path)?;
	let plaintext = std::fs::read(plaintext_path.as_ref())?;

	let ciphertext = public.encrypt(&plaintext)?;

	write_with_msg(ciphertext_path.as_ref(), &ciphertext, "Ciphertext")?;

	Ok(())
}

pub(crate) fn p256_asymmetric_decrypt<P: AsRef<Path>>(
	plaintext_path: P,
	ciphertext_path: P,
	master_seed_path: P,
	output_hex: bool,
) -> Result<(), Error> {
	let pair = P256Pair::from_hex_file(master_seed_path)?;
	let ciphertext = std::fs::read(ciphertext_path.as_ref())?;

	let plaintext = pair.decrypt(&ciphertext)?;
	let file_contents: Zeroizing<Vec<u8>> = if output_hex {
		Zeroizing::new(qos_hex::encode_to_vec(&plaintext))
	} else {
		plaintext
	};

	write_secret_with_msg(
		plaintext_path.as_ref(),
		&file_contents,
		"Plaintext",
	)?;

	Ok(())
}

pub(crate) fn get_ephemeral_key_hex<P: AsRef<Path>>(
	attestation_doc_path: P,
	ephemeral_key_path: P,
) -> Result<(), Error> {
	let bytes = fs::read(attestation_doc_path)
		.map_err(Error::FailedToReadAttestationDoc)?;
	let attestation_doc: AttestationDoc =
		extract_attestation_doc(bytes.as_ref(), true, None, None)?;
	let public_key =
		attestation_doc.public_key.ok_or(Error::AttestationDocMissingField)?;
	let p256 = public_key
		.get(..qos_nsm::nitro::P256_PUBLIC_LEN)
		.ok_or(Error::AttestationDocMissingField)?;
	P256Public::from_bytes(p256)?.to_hex_file(ephemeral_key_path)?;
	Ok(())
}

pub(crate) fn display<P: AsRef<Path>>(
	display_type: &DisplayType,
	file_path: P,
	json: bool,
) -> Result<(), Error> {
	match *display_type {
		DisplayType::Manifest => {
			let decoded = read_manifest_compat(file_path)?;

			if json {
				println!("{}", serde_json::to_string(&decoded).unwrap());
			} else {
				println!("{decoded:#?}");
			}
		}
		DisplayType::ManifestEnvelope => {
			let decoded = read_manifest_envelope_compat(file_path)?;

			if json {
				println!("{}", serde_json::to_string(&decoded).unwrap());
			} else {
				println!("{decoded:#?}");
			}
		}
		DisplayType::GenesisOutput => {
			let bytes = fs::read(file_path)
				.map_err(|e| Error::ReadShare(e.to_string()))?;
			let decoded = GenesisOutput::try_from_slice(&bytes)?;
			println!("{decoded:#?}");
		}
	}
	Ok(())
}

pub(crate) fn json_to_borsh<P: AsRef<Path>>(
	display_type: &DisplayType,
	file_path: P,
	output_path: P,
) -> Result<(), Error> {
	match *display_type {
		DisplayType::Manifest => {
			let manifest = read_manifest_v1_compat(&file_path)?;
			let borsh_bytes = borsh::to_vec(&manifest)?;
			fs::write(&output_path, borsh_bytes).map_err(|e| {
				Error::FailedToWrite {
					path: output_path.as_ref().display().to_string(),
					error: e.to_string(),
				}
			})?;
		}
		DisplayType::ManifestEnvelope => {
			let envelope = read_manifest_envelope_v1_compat(&file_path)?;
			let borsh_bytes = borsh::to_vec(&envelope)?;
			fs::write(&output_path, borsh_bytes).map_err(|e| {
				Error::FailedToWrite {
					path: output_path.as_ref().display().to_string(),
					error: e.to_string(),
				}
			})?;
		}
		DisplayType::GenesisOutput => {
			// GenesisOutput doesn't implement serde, so we can't read it from JSON
			return Err(Error::ReadShare(
				"GenesisOutput cannot be converted from JSON".to_string(),
			));
		}
	}
	Ok(())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dangerous_dev_boot<P: AsRef<Path>>(
	uri: &str,
	pivot_path: P,
	restart: RestartPolicy,
	args: Vec<String>,
	host_config: Vec<BridgeConfig>,
	unsafe_eph_path_override: Option<&str>,
) -> Result<(), Error> {
	// Generate a quorum key
	let quorum_pair = P256Pair::generate().expect("Failed P256 key gen");
	let quorum_public_der = quorum_pair.public_key().to_bytes();
	let member = QuorumMember {
		alias: DANGEROUS_DEV_BOOT_MEMBER.to_string(),
		pub_key: quorum_public_der.clone(),
	};

	// Shard it with N=2, K=2
	let shares = qos_crypto::shamir::shares_generate(
		&quorum_pair.to_master_seed()[..],
		2,
		2,
	)
	.unwrap();
	assert_eq!(
		shares.len(),
		2,
		"Error generating shares - did not get exactly two shares."
	);

	// Read in the pivot
	let pivot_path = pivot_path.as_ref();
	let pivot = fs::read(pivot_path).unwrap_or_else(|e| {
		panic!(
			"dangerous_dev_boot: Could not read pivot binary from {}: {e}",
			pivot_path.display()
		)
	});

	let mock_pcr = vec![0; 48];
	// Create a manifest with manifest set of 1
	// everything below is hardcoded except pivot config
	let manifest = Manifest {
		namespace: Namespace {
			name: DANGEROUS_DEV_BOOT_NAMESPACE.to_string(),
			nonce: u32::MAX,
			quorum_key: quorum_public_der,
		},
		enclave: NitroConfig {
			pcr0: mock_pcr.clone(),
			pcr1: mock_pcr.clone(),
			pcr2: mock_pcr.clone(),
			pcr3: mock_pcr,
			qos_commit: "mock-qos-commit-ref".to_string(),
			aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
		},
		pivot: PivotConfig {
			hash: sha_256(&pivot),
			restart,
			args,
			bridge_config: host_config,
			debug_mode: false,
		},
		manifest_set: ManifestSet {
			threshold: 1,
			// The only member is the quorum member
			members: vec![member.clone()],
		},
		share_set: ShareSet {
			threshold: 2,
			// The only member is the quorum member
			members: vec![member.clone()],
		},
		patch_set: PatchSet { threshold: 0, members: vec![] },
	};

	// Create and post the boot standard instruction
	let manifest_envelope = {
		let signature =
			quorum_pair.sign(&manifest.qos_hash()).expect("Failed to sign");
		Box::new(VersionedManifestEnvelope::V1(ManifestEnvelope {
			manifest,
			manifest_set_approvals: vec![Approval { signature, member }],
			share_set_approvals: vec![],
		}))
	};

	let document = boot_standard_attestation_doc_with_fallback(
		uri,
		manifest_envelope.as_ref().clone(),
		pivot,
	)
	.unwrap();
	let attestation_doc = extract_attestation_doc(&document, true, None, None)?;

	// Pull out the ephemeral key or use the override
	let eph_pub: P256Public = if let Some(eph_path) = unsafe_eph_path_override {
		P256Pair::from_hex_file(eph_path)
			.unwrap_or_else(|e| {
				panic!(
					"dangerous_dev_boot: Could not read ephemeral key from {eph_path:?}: {e:?}"
				)
			})
			.public_key()
	} else {
		P256Public::from_bytes(&attestation_doc.public_key.expect(
			"dangerous_dev_boot: No ephemeral key in the attestation doc",
		))
		.expect("dangerous_dev_boot: Ephemeral key not valid public key")
	};

	// Create ShareSet approval
	let approval = Approval {
		signature: quorum_pair
			.sign(&manifest_envelope.manifest_hash())
			.expect("Failed to sign"),
		member: QuorumMember {
			pub_key: quorum_pair.public_key().to_bytes(),
			alias: DANGEROUS_DEV_BOOT_MEMBER.to_string(),
		},
	};

	// Post the share a first time. It won't work (1/2 shares aren't enough)
	let req1 = ProtocolMsg::ProvisionRequest {
		share: eph_pub
			.encrypt(&shares[0])
			.expect("Failed to encrypt share to eph key."),
		approval: approval.clone(),
	};
	let resp1 = request::post(uri, &req1).unwrap();
	assert!(
		matches!(
			resp1,
			ProtocolMsg::ProvisionResponse { reconstructed: false }
		),
		"{resp1:?}"
	);

	// Post the second share; expected to reconstruct.
	let req2 = ProtocolMsg::ProvisionRequest {
		share: eph_pub
			.encrypt(&shares[1])
			.expect("Failed to encrypt share to eph key."),
		approval,
	};
	let resp2 = request::post(uri, &req2).unwrap();
	assert!(matches!(
		resp2,
		ProtocolMsg::ProvisionResponse { reconstructed: true }
	));

	println!("Enclave is provisioned!");
	Ok(())
}

pub(crate) fn shamir_split(
	secret_path: String,
	total_shares: usize,
	threshold: usize,
	output_dir: &str,
) -> Result<(), Error> {
	let secret = Zeroizing::new(fs::read(&secret_path).map_err(|e| {
		Error::FailedToRead { path: secret_path, error: e.to_string() }
	})?);
	let shares =
		qos_crypto::shamir::shares_generate(&secret, total_shares, threshold)
			.unwrap();

	for (i, share) in shares.iter().enumerate() {
		let file_name = format!("{}.share", i + 1);
		let file_path = PathBuf::from(&output_dir).join(&file_name);
		write_secret_with_msg(&file_path, &share[..], &file_name)?;
	}

	Ok(())
}

pub(crate) fn shamir_reconstruct(
	shares: Vec<String>,
	output_path: &str,
) -> Result<(), Error> {
	let shares = shares
		.into_iter()
		.map(|p| {
			fs::read(&p).map(Zeroizing::new).map_err(|e| Error::FailedToRead {
				path: p,
				error: e.to_string(),
			})
		})
		.collect::<Result<Vec<Zeroizing<Vec<u8>>>, Error>>()?;

	let secret = qos_crypto::shamir::shares_reconstruct(shares).unwrap();

	write_secret_with_msg(
		output_path.as_ref(),
		&secret,
		"Reconstructed secret",
	)?;

	Ok(())
}

fn find_file_paths<P: AsRef<Path>>(dir: P) -> Vec<PathBuf> {
	assert!(
		dir.as_ref().is_dir(),
		"Not a valid directory: {}",
		dir.as_ref().display()
	);

	fs::read_dir(dir.as_ref())
		.unwrap_or_else(|_| {
			panic!("Failed to read dir {}", dir.as_ref().display())
		})
		.map(|p| p.unwrap().path())
		.filter(|p| {
			// macOS creates ._ (dot-underscore) resource fork files when files
			// are copied to non-HFS volumes. We want to ignore these
			p.file_name()
				.and_then(|n| n.to_str())
				.is_none_or(|n| !n.starts_with("._"))
		})
		.collect()
}

fn nonzero_threshold<P: AsRef<Path>>(dir: P) -> Result<u32, Error> {
	match find_threshold(&dir)? {
		0 => Err(Error::ZeroThreshold(dir.as_ref().to_path_buf())),
		threshold => Ok(threshold),
	}
}

fn find_threshold<P: AsRef<Path>>(dir: P) -> Result<u32, Error> {
	// We expect the threshold file to be named `quorum_threshold` and contain a
	// single line with just the a base 10 number. It should live in the
	// directory containing the keys in the set.

	let probably_threshold: Vec<u32> = find_file_paths(&dir)
		.iter()
		.filter(|path| {
			let file_name = split_file_name(path);
			file_name.len() == 1
				&& file_name
					.first()
					.is_some_and(|s| s.as_str() == QUORUM_THRESHOLD_FILE)
		})
		.map(|path| {
			let contents = read_file_string(path)?;
			contents
				.lines()
				.next() // First line
				.and_then(|line| line.trim().parse().ok())
				.ok_or_else(|| Error::InvalidQuorumThreshold(path.clone()))
		})
		.collect::<Result<_, Error>>()?;

	match probably_threshold.as_slice() {
		[threshold] => Ok(*threshold),
		found => Err(Error::QuorumThresholdFileCount {
			dir: dir.as_ref().to_path_buf(),
			found: found.len(),
		}),
	}
}

fn get_share_set<P: AsRef<Path>>(dir: P) -> Result<ShareSet, Error> {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let mut file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public = P256Public::from_hex_file(path).unwrap_or_else(|e| {
				panic!(
					"get_share_set: Could not read public key from {}: {e:?}",
					path.display()
				)
			});
			Some(QuorumMember {
				alias: mem::take(&mut file_name[0]),
				pub_key: public.to_bytes(),
			})
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	Ok(ShareSet { members, threshold: find_threshold(dir)? })
}

fn get_manifest_set<P: AsRef<Path>>(dir: P) -> Result<ManifestSet, Error> {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let mut file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public = P256Public::from_hex_file(path).unwrap_or_else(|e| {
				panic!(
					"get_manifest_set: Could not read public key from {}: {e:?}",
					path.display()
				)
			});
			Some(QuorumMember {
				alias: mem::take(&mut file_name[0]),
				pub_key: public.to_bytes(),
			})
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	Ok(ManifestSet { members, threshold: find_threshold(dir)? })
}

fn get_patch_set<P: AsRef<Path>>(dir: P) -> Result<PatchSet, Error> {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public = P256Public::from_hex_file(path).unwrap_or_else(|e| {
				panic!(
					"get_patch_set: Could not read public key from {}: {e:?}",
					path.display()
				)
			});
			Some(MemberPubKey { pub_key: public.to_bytes() })
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	Ok(PatchSet { members, threshold: find_threshold(dir)? })
}

fn get_genesis_set<P: AsRef<Path>>(dir: P) -> Result<GenesisSet, Error> {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let mut file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public = P256Public::from_hex_file(path)
				.map_err(|e| {
					panic!(
						"Could not read hex from share_key.pub: {}: {e:?}",
						path.display()
					)
				})
				.unwrap();

			Some(QuorumMember {
				alias: mem::take(&mut file_name[0]),
				pub_key: public.to_bytes(),
			})
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	Ok(GenesisSet { members, threshold: find_threshold(dir)? })
}

fn find_approvals<P: AsRef<Path>>(
	boot_dir: P,
	manifest_hash: &Hash256,
	manifest_set: &ManifestSet,
) -> Result<Vec<Approval>, Error> {
	let approvals: Vec<Approval> = read_approval_files(boot_dir, |b| {
		let approval: serde_json::Value = serde_json::from_slice(b)?;
		if is_v3_approval(&approval) {
			return Ok(None);
		}
		serde_json::from_value(approval).map(Some)
	})?
	.into_iter()
	.flatten()
	.map(|approval: Approval| {
		if !manifest_set.members.contains(&approval.member) {
			return Err(Error::ApprovalMemberNotInManifestSet(
				approval.member.alias,
			));
		}

		let pub_key = P256Public::from_bytes(&approval.member.pub_key)
			.map_err(Error::P256)?;
		pub_key
			.verify(manifest_hash, &approval.signature)
			.map_err(|_| Error::InvalidSignature)?;

		Ok(approval)
	})
	.collect::<Result<_, Error>>()?;
	if approvals.len() < manifest_set.threshold as usize {
		return Err(Error::NotEnoughApprovals {
			found: approvals.len(),
			threshold: manifest_set.threshold,
		});
	}

	Ok(approvals)
}

/// A v3 approval is a JSON object with a `type` member; a pre-v3 approval
/// has none.
fn is_v3_approval(approval: &serde_json::Value) -> bool {
	approval.get("type").is_some()
}

fn read_approval_files<T>(
	dir: impl AsRef<Path>,
	parse: impl Fn(&[u8]) -> serde_json::Result<T>,
) -> Result<Vec<T>, Error> {
	find_file_paths(&dir)
		.iter()
		.filter(|path| {
			split_file_name(path)
				.last()
				.is_some_and(|s| s.as_str() == APPROVAL_EXT)
		})
		.map(|path| Ok(parse(&read_file(path)?)?))
		.collect()
}

fn read_manifest_compat<P: AsRef<Path>>(
	file: P,
) -> Result<VersionedManifest, Error> {
	let bytes = fs::read(file).map_err(Error::FailedToReadManifestFile)?;
	VersionedManifest::try_from_slice_compat(&bytes).map_err(Error::from)
}

fn read_manifest_v1_compat<P: AsRef<Path>>(
	file: P,
) -> Result<ManifestV1, Error> {
	match read_manifest_compat(file)? {
		VersionedManifest::V2(_) => Err(Error::ManifestV2NotConvertibleToBorsh),
		VersionedManifest::V1(manifest) => Ok(manifest),
		VersionedManifest::V0(manifest) => Ok(manifest.into()),
		_ => Err(Error::UnsupportedManifestVersion),
	}
}

fn read_attestation_doc<P: AsRef<Path>>(
	path: P,
	unsafe_skip_attestation: bool,
) -> Result<AttestationDoc, Error> {
	let cose_sign1_der =
		fs::read(path).map_err(Error::FailedToReadAttestationDoc)?;

	extract_attestation_doc(
		cose_sign1_der.as_ref(),
		unsafe_skip_attestation,
		None,
		None,
	)
}

fn read_manifest_envelope_compat<P: AsRef<Path>>(
	file: P,
) -> Result<VersionedManifestEnvelope, Error> {
	let bytes = fs::read(file).map_err(Error::FailedToReadManifestFile)?;

	VersionedManifestEnvelope::try_from_slice_compat(&bytes)
		.map_err(Error::from)
}

fn read_manifest_envelope_v1_compat<P: AsRef<Path>>(
	file: P,
) -> Result<ManifestEnvelopeV1, Error> {
	match read_manifest_envelope_compat(file)? {
		VersionedManifestEnvelope::V3(_) => {
			Err(Error::UnsupportedManifestVersion)
		}
		VersionedManifestEnvelope::V2(_) => {
			Err(Error::ManifestV2NotConvertibleToBorsh)
		}
		VersionedManifestEnvelope::V1(envelope) => Ok(envelope),
		VersionedManifestEnvelope::V0(envelope) => Ok(ManifestEnvelopeV1 {
			manifest: envelope.manifest.into(),
			manifest_set_approvals: envelope.manifest_set_approvals,
			share_set_approvals: envelope.share_set_approvals,
		}),
	}
}

fn read_attestation_approval<P: AsRef<Path>>(
	path: P,
) -> Result<Approval, Error> {
	let manifest_envelope =
		fs::read(path).map_err(Error::FailedToReadAttestationApproval)?;

	serde_json::from_slice(&manifest_envelope)
		.map_err(|_| Error::FileDidNotHaveValidAttestationApproval)
}

fn lines_to_entries<P: AsRef<Path>>(path: P) -> Vec<[String; 2]> {
	let file = File::open(path).expect("failed to open a file");

	let lines = std::io::BufReader::new(file)
		.lines()
		.collect::<Result<Vec<String>, _>>()
		.unwrap();

	lines
		.into_iter()
		.map(|line| {
			let entry: Vec<_> = line.split(' ').map(String::from).collect();
			entry.try_into().expect("Not exactly 2 words in line of file")
		})
		.collect()
}

struct QosPcrs {
	pcr0: Vec<u8>,
	pcr1: Vec<u8>,
	pcr2: Vec<u8>,
}

fn get_entry(
	entries: &[[String; 2]],
	index: usize,
	expected_label: &str,
) -> Vec<u8> {
	let [value, label] = &entries[index];
	assert_eq!(label, expected_label, "Label of entry does not match");
	qos_hex::decode(&value[..])
		.unwrap_or_else(|_| panic!("Invalid hex for {expected_label}"))
}

fn extract_qos_pcrs<P: AsRef<Path>>(qos_release_dir_path: P) -> QosPcrs {
	let pcr_path = PathBuf::from(qos_release_dir_path.as_ref()).join(PCRS_PATH);

	let entries = lines_to_entries(pcr_path);
	QosPcrs {
		pcr0: get_entry(&entries, 0, "PCR0"),
		pcr1: get_entry(&entries, 1, "PCR1"),
		pcr2: get_entry(&entries, 2, "PCR2"),
	}
}

fn find_pcr3<P: AsRef<Path>>(file_path: P) -> Result<String, Error> {
	let path = file_path.as_ref();
	let contents = read_file_string(path)?;
	contents
		.lines()
		.next()
		.map(str::to_string)
		.ok_or_else(|| Error::EmptyPcr3PreimageFile(path.to_path_buf()))
}

fn pcr3_from_preimage(role_arn: &str) -> Vec<u8> {
	let preimage = {
		// Pad preimage with 48 bytes
		let mut preimage = [0u8; 48].to_vec();
		preimage.extend_from_slice(role_arn.as_bytes());
		preimage
	};

	sha_384(&preimage).to_vec()
}

fn extract_pcr3<P: AsRef<Path>>(file_path: P) -> Result<Vec<u8>, Error> {
	Ok(pcr3_from_preimage(&find_pcr3(file_path)?))
}

/// Check `pcr3_preimage` against the manifest's PCR3, then the setup
/// attestation document against `enclave` and `manifest_hash`.
fn verify_setup(
	kinds: EphemeralKinds,
	attestation_doc: &AttestationDoc,
	pcr3_preimage: &str,
	enclave: &NitroConfig,
	manifest_hash: &[u8],
) -> Result<(), Error> {
	check_pcr3_preimage_against_manifest(pcr3_preimage, &enclave.pcr3)?;
	kinds.verify_setup_attestation(
		attestation_doc,
		ManifestAttestationInput {
			manifest_hash,
			pcr0: &enclave.pcr0,
			pcr1: &enclave.pcr1,
			pcr2: &enclave.pcr2,
			pcr3: &enclave.pcr3,
		},
	)?;
	Ok(())
}

fn check_pcr3_preimage_against_manifest(
	pcr3_preimage: &str,
	manifest_pcr3: &[u8],
) -> Result<(), Error> {
	let file_pcr3 = pcr3_from_preimage(pcr3_preimage);
	if file_pcr3 == manifest_pcr3 {
		Ok(())
	} else {
		Err(Error::Pcr3PreimageDoesNotMatchManifest {
			manifest_pcr3: qos_hex::encode(manifest_pcr3),
			file_pcr3: qos_hex::encode(&file_pcr3),
		})
	}
}

fn extract_pivot_hash<P: AsRef<Path>>(file_path: P) -> Result<Hash256, Error> {
	let contents = read_file_string(file_path.as_ref())?;
	let line = contents.lines().next().ok_or(Error::PivotHashNot256Bits)?;
	qos_hex::decode(line)?.try_into().map_err(|_| Error::PivotHashNot256Bits)
}

/// Extract the attestation doc from a COSE Sign1 structure. Validates the cert
/// chain and basic semantics.
///
/// # Errors
///
/// Errors if extraction or validation fails, the root certificate override
/// cannot be read, or the system clock reads before the Unix epoch.
pub(crate) fn extract_attestation_doc(
	cose_sign1_der: &[u8],
	unsafe_skip_attestation: bool,
	// in seconds since unix epoch
	validation_time_override: Option<u64>,
	root_cert_path_override: Option<String>,
) -> Result<AttestationDoc, Error> {
	if unsafe_skip_attestation {
		return Ok(unsafe_attestation_doc_from_der(cose_sign1_der)?);
	}
	let validation_time = if let Some(t) = validation_time_override {
		t
	} else {
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map_err(|_| Error::SystemClockBeforeUnixEpoch)?
			.as_secs()
	};
	let root_cert = match root_cert_path_override {
		Some(path) => read_file(Path::new(&path))?,
		None => cert_from_pem(AWS_ROOT_CERT_PEM)?,
	};
	Ok(attestation_doc_from_der(cose_sign1_der, &root_cert, validation_time)?)
}
/// Get the file name from a path and split on `"."`.
fn split_file_name(p: &Path) -> Vec<String> {
	let file_name =
		p.file_name().map(std::ffi::OsStr::to_string_lossy).unwrap();
	file_name.split('.').map(String::from).collect()
}

/// Write `buf` to the file specified by `path` and write to stdout that
/// `item_name` was written to `path`.
fn write_with_msg(
	path: &Path,
	buf: &[u8],
	item_name: &str,
) -> Result<(), Error> {
	fs::write(path, buf).map_err(|e| failed_to_write(path, &e))?;
	println!("{item_name} written to: {}", path.display());
	Ok(())
}

fn write_secret_with_msg(
	path: &Path,
	buf: &[u8],
	item_name: &str,
) -> Result<(), Error> {
	use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

	fs::OpenOptions::new()
		.write(true)
		.create(true)
		.truncate(true)
		.mode(0o600)
		.open(path)
		.and_then(|mut file| {
			file.set_permissions(fs::Permissions::from_mode(0o600))?;
			file.write_all(buf)
		})
		.map_err(|e| failed_to_write(path, &e))?;
	println!("{item_name} written to: {}", path.display());
	Ok(())
}

fn failed_to_write(path: &Path, error: &io::Error) -> Error {
	Error::FailedToWrite {
		path: path.display().to_string(),
		error: error.to_string(),
	}
}

struct Prompter<R, W> {
	reader: R,
	writer: W,
}

impl<R, W> Prompter<R, W>
where
	R: BufRead,
	W: Write,
{
	fn prompt(&mut self, question: &str) -> String {
		writeln!(&mut self.writer, "{question}").expect("Unable to write");
		let mut s = String::new();
		let _amt = self.reader.read_line(&mut s).expect("Unable to read");
		s.trim().to_string()
	}

	fn prompt_is_yes(&mut self, question: &str) -> bool {
		// Fixed amount of attempts to avoid a "while true" loop
		let mut attempts = 3;
		// First prompt is the question. Subsequent prompts (if any) are the reminder to answer either yes or no.
		let mut prompt = question;

		while attempts > 0 {
			let answer = self.prompt(prompt);

			if ["yes", "Yes", "YES", "Y", "y"].contains(&answer.as_ref()) {
				return true;
			}

			if ["no", "No", "NO", "N", "n"].contains(&answer.as_ref()) {
				return false;
			}

			attempts -= 1;
			prompt = "Please answer with either \"yes\" (y) or \"no\" (n)";
		}
		false
	}
}

#[cfg(test)]
mod tests {
	use std::vec;

	use qos_core::protocol::{
		QosHash,
		msg::ProtocolMsgEncoding,
		services::boot::{
			Approval, DnsConfig, Manifest, ManifestEnvelope,
			ManifestEnvelopeV2, ManifestSet, ManifestV2, ManifestVersion,
			MemberPubKey, Namespace, NitroConfig, PatchSet, PivotConfig,
			PivotConfigV2, PivotEnv, QuorumMember, RestartPolicy, ShareSet,
			VersionedManifest, VersionedManifestEnvelope,
		},
	};
	use qos_nsm::nitro::{AWS_ROOT_CERT_PEM, cert_from_pem};
	use qos_p256::{P256Pair, P256Public};
	use qos_test_primitives::PathWrapper;

	use super::{
		Prompter, approve_manifest_human_verifications,
		approve_manifest_programmatic_verifications,
		proxy_re_encrypt_share_human_verifications,
		proxy_re_encrypt_share_programmatic_verifications,
	};

	struct Setup {
		manifest: VersionedManifest,
		manifest_set: ManifestSet,
		share_set: ShareSet,
		nitro_config: NitroConfig,
		pivot_hash: Vec<u8>,
		quorum_key: P256Public,
		manifest_envelope: VersionedManifestEnvelope,
		patch_set: PatchSet,
	}
	fn setup() -> Setup {
		let pairs: Vec<_> =
			(0..3).map(|_| P256Pair::generate().unwrap()).collect();

		let members: Vec<_> = pairs
			.iter()
			.enumerate()
			.map(|(i, pair)| QuorumMember {
				pub_key: pair.public_key().to_bytes(),
				alias: i.to_string(),
			})
			.collect();
		let patch_members = members
			.iter()
			.cloned()
			.map(|m| MemberPubKey { pub_key: m.pub_key })
			.collect();

		let manifest_set =
			ManifestSet { members: members.clone(), threshold: 2 };
		let share_set = ShareSet { members: members.clone(), threshold: 2 };
		let patch_set = PatchSet { members: patch_members, threshold: 2 };
		let nitro_config = NitroConfig {
			pcr0: vec![1; 42],
			pcr1: vec![2; 42],
			pcr2: vec![3; 42],
			pcr3: vec![4; 42],
			qos_commit: "good-qos-commit".to_string(),
			aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
		};
		let pivot_hash = vec![5; 32];
		let quorum_key: P256Public = P256Pair::generate().unwrap().public_key();

		let manifest_v1 = Manifest {
			namespace: Namespace {
				name: "test-namespace".to_string(),
				nonce: 2,
				quorum_key: quorum_key.to_bytes(),
			},
			pivot: PivotConfig {
				hash: pivot_hash.clone().try_into().unwrap(),
				restart: RestartPolicy::Never,
				args: ["--option1", "argument"]
					.into_iter()
					.map(String::from)
					.collect(),
				..Default::default()
			},
			manifest_set: manifest_set.clone(),
			share_set: share_set.clone(),
			patch_set: patch_set.clone(),
			enclave: nitro_config.clone(),
		};
		let manifest = VersionedManifest::V1(manifest_v1.clone());

		let manifest_envelope =
			VersionedManifestEnvelope::V1(ManifestEnvelope {
				manifest: manifest_v1.clone(),
				manifest_set_approvals: std::iter::zip(
					pairs[..2].iter(),
					members.iter(),
				)
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_v1.qos_hash()).unwrap(),
					member: member.clone(),
				})
				.collect(),
				share_set_approvals: vec![],
			});

		Setup {
			manifest,
			manifest_set,
			share_set,
			nitro_config,
			pivot_hash,
			quorum_key,
			manifest_envelope,
			patch_set,
		}
	}

	/// Return the v1 manifest for tests that intentionally build v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest.
	fn v1_manifest(manifest: &VersionedManifest) -> &Manifest {
		match manifest {
			VersionedManifest::V1(manifest) => manifest,
			_ => panic!("expected v1 manifest in test setup"),
		}
	}

	/// Build a v2 manifest mirroring the v1 test fixture, with optional DNS
	/// resolver configuration.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest.
	fn v2_manifest_from(
		manifest: &VersionedManifest,
		dns: Option<DnsConfig>,
	) -> VersionedManifest {
		let manifest = v1_manifest(manifest).clone();
		VersionedManifest::V2(ManifestV2 {
			version: ManifestVersion::V2,
			namespace: manifest.namespace,
			pivot: PivotConfigV2 {
				hash: manifest.pivot.hash,
				restart: manifest.pivot.restart,
				bridge_config: manifest.pivot.bridge_config,
				debug_mode: manifest.pivot.debug_mode,
				args: manifest.pivot.args,
				env: PivotEnv::new(),
			},
			manifest_set: manifest.manifest_set,
			share_set: manifest.share_set,
			enclave: manifest.enclave,
			dns,
		})
	}

	/// Return the v1 manifest envelope for tests that intentionally build v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest envelope.
	fn v1_manifest_envelope(
		envelope: &VersionedManifestEnvelope,
	) -> &ManifestEnvelope {
		match envelope {
			VersionedManifestEnvelope::V1(envelope) => envelope,
			_ => panic!("expected v1 manifest envelope in test setup"),
		}
	}

	/// Return a mutable v1 manifest envelope for tests that intentionally build
	/// v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest envelope.
	fn v1_manifest_envelope_mut(
		envelope: &mut VersionedManifestEnvelope,
	) -> &mut ManifestEnvelope {
		match envelope {
			VersionedManifestEnvelope::V1(envelope) => envelope,
			_ => panic!("expected v1 manifest envelope in test setup"),
		}
	}

	#[test]
	fn manifest_envelope_protocol_encodings_try_v1_borsh_first() {
		let Setup { manifest_envelope, .. } = setup();
		let manifest =
			v1_manifest_envelope(&manifest_envelope).manifest.clone();

		assert_eq!(
			super::manifest_envelope_protocol_encodings(&manifest_envelope),
			[ProtocolMsgEncoding::Borsh, ProtocolMsgEncoding::Json]
		);

		let v2_envelope = VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
			manifest: ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: manifest.manifest_set,
				share_set: manifest.share_set,
				enclave: manifest.enclave,
				dns: None,
			},
			manifest_set_approvals: vec![],
			share_set_approvals: vec![],
		});

		assert_eq!(
			super::manifest_envelope_protocol_encodings(&v2_envelope),
			[ProtocolMsgEncoding::Json]
		);
	}

	mod approve_manifest_programmatic_verifications {
		use super::*;

		#[test]
		fn works() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			assert!(approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatch_manifest_set() {
			let Setup {
				manifest,
				mut manifest_set,
				share_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			manifest_set.members.get_mut(0).unwrap().alias =
				"vape2live".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_share_set() {
			let Setup {
				manifest,
				manifest_set,
				mut share_set,
				patch_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			share_set.members.get_mut(0).unwrap().alias =
				"vape2live".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_patch_set() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut patch_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			patch_set.members.get_mut(0).unwrap().pub_key = vec![1; 65];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_pcr0() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr0 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_pcr1() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			nitro_config.pcr1 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_pcr2() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr2 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_pcr3() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr3 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_qos_commit() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			nitro_config.qos_commit = "bad qos commit".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_pivot_hash() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				nitro_config,
				pivot_hash: _,
				quorum_key,
				..
			} = setup();

			let pivot_hash = vec![42; 32];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}

		#[test]
		fn rejects_mismatched_quorum_key() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				nitro_config,
				pivot_hash,
				..
			} = setup();

			let quorum_key: P256Public =
				P256Pair::generate().unwrap().public_key();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&manifest_set,
				&share_set,
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key,
			));
		}
	}

	mod approve_manifest_human_verifications {
		use super::*;
		#[test]
		fn human_verification_works() {
			let Setup { manifest, .. } = setup();

			let mut vec_out = Vec::<u8>::new();
			let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nyes\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));
		}

		#[test]
		fn exits_early_with_bad_namespace_name() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nNo\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[1],
				"Is this the correct namespace name: test-namespace? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_namespace_nonce() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nye".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[2],
				"Is this the correct namespace nonce: 2? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_restart_policy() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[3],
				"Is this the correct pivot restart policy: RestartPolicy::Never? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_pivot_args() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(output[4], "Are these the correct pivot args:");
			assert_eq!(output[5], "[\"--option1\", \"argument\"]?");
			assert_eq!(output[6], "(y/n)");
		}

		#[test]
		fn exits_early_with_bad_manifest_schema_version() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "no\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[0],
				"Is this the correct manifest schema version: v1? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_debug_mode() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[7],
				"Is this the correct pivot debug mode: false? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_bridge_config() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[8],
				"Is this the correct pivot bridge configuration:"
			);
			assert_eq!(output[9], "[]?");
			assert_eq!(output[10], "(y/n)");
		}

		#[test]
		fn prompts_each_v2_dns_configuration() {
			for (dns, expected) in [
				(None, "Is this the correct DNS configuration: absent? (y/n)"),
				(
					Some(DnsConfig { resolvers: vec![] }),
					"Is this the correct DNS configuration: configured with no resolvers? (y/n)",
				),
				(
					Some(DnsConfig {
						resolvers: vec!["1.1.1.1".parse().unwrap()],
					}),
					"Are these the correct DNS resolvers:",
				),
			] {
				let Setup { manifest, .. } = setup();
				let manifest = v2_manifest_from(&manifest, dns);

				let mut vec_out: Vec<u8> = vec![];
				let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nyes\nno".as_bytes();
				let mut prompter =
					Prompter { reader: vec_in, writer: &mut vec_out };

				assert!(!approve_manifest_human_verifications(
					&manifest,
					&mut prompter
				));

				let output = String::from_utf8(vec_out).unwrap();
				let output: Vec<_> = output.split('\n').collect();
				assert_eq!(
					output[0],
					"Is this the correct manifest schema version: v2? (y/n)"
				);
				assert_eq!(output[11], expected);
			}
		}
	}

	mod proxy_re_encrypt_share_programmatic_verifications {
		use super::*;

		#[test]
		fn accepts_valid() {
			let Setup { manifest_set, share_set, manifest_envelope, .. } =
				setup();

			let member = share_set.members[0].clone();
			assert!(proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&manifest_set,
				&member
			));
		}

		#[test]
		fn rejects_invalid_approval() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.get_mut(0)
				.unwrap()
				.signature = vec![0; 32];

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&manifest_set,
				&member
			));
		}

		#[test]
		fn rejects_approval_from_member_not_part_of_manifest_set() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.get_mut(0)
				.unwrap()
				.member
				.alias = "not-a-member".to_string();

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&manifest_set,
				&member
			));
		}

		#[test]
		fn rejects_if_not_enough_approvals() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.pop()
				.unwrap();

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&manifest_set,
				&member
			));
		}

		#[test]
		fn rejects_mismatched_manifest_sets() {
			let Setup {
				mut manifest_set, share_set, manifest_envelope, ..
			} = setup();

			manifest_set.members.push(QuorumMember {
				alias: "got what plants need".to_string(),
				pub_key: P256Pair::generate().unwrap().public_key().to_bytes(),
			});

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&manifest_set,
				&member
			));
		}
	}

	mod proxy_re_encrypt_share_human_verifications {
		use super::*;
		#[test]
		fn accepts_all_yes_responses() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));
		}

		#[test]
		fn accepts_with_some_typos_from_operator() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			// Try all the accepted yes variants: y, yes, Yes, and YES!
			let vec_in = "y\nyes\nyea\ntes\nYes\nYES\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output,
				vec![
					"Is this the correct namespace name: test-namespace? (y/n)",
					"Is this the correct namespace nonce: 2? (y/n)",
					"Does this AWS IAM role belong to the intended organization: pr3? (y/n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"The following manifest set members approved:",
					"\talias: 0",
					"\talias: 1",
					"Is this ok? (y/n)",
				]
			);
		}

		#[test]
		fn exits_early_bad_namespace_name() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "no\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			assert_eq!(
				&output,
				"Is this the correct namespace name: test-namespace? (y/n)\n"
			);
		}

		#[test]
		fn exits_early_bad_namespace_nonce() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nno\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output.last().unwrap(),
				&"Is this the correct namespace nonce: 2? (y/n)"
			);
		}

		#[test]
		fn exits_early_bad_iam_role() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nNO\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output.last().unwrap(),
				&"Does this AWS IAM role belong to the intended organization: pr3? (y/n)"
			);
		}

		#[test]
		fn exits_early_bad_manifest_set_members() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();

			assert_eq!(
				output[3],
				"The following manifest set members approved:"
			);
			assert_eq!(output[4], "\talias: 0");
			assert_eq!(output[5], "\talias: 1");
			assert_eq!(output[6], "Is this ok? (y/n)");
			assert_eq!(output.len(), 7);
		}

		#[test]
		fn exits_after_three_hesitations() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "maybe\ndunno\nunsure\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();

			assert_eq!(
				output,
				vec![
					"Is this the correct namespace name: test-namespace? (y/n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
				]
			);
		}
	}

	mod pcr3_preimage_verification {
		use super::super::{
			Error, check_pcr3_preimage_against_manifest, pcr3_from_preimage,
		};

		const ROLE_ARN: &str = "arn:aws:iam::123456789012:role/Webserver";
		const EXPECTED_PCR3_HEX: &str = "78fce75db17cd4e0a3fb8dad3ad128ca5e77edbb2b2c7f75329dccd99aa5f6ef4fc1f1a452e315b9e98f9e312e6921e6";

		#[test]
		fn pcr3_from_preimage_derives_expected_pcr3() {
			assert_eq!(
				pcr3_from_preimage(ROLE_ARN),
				qos_hex::decode(EXPECTED_PCR3_HEX).unwrap()
			);
		}

		#[test]
		fn check_pcr3_preimage_against_manifest_enforces_match() {
			let manifest_pcr3 = pcr3_from_preimage(ROLE_ARN);
			assert!(
				check_pcr3_preimage_against_manifest(ROLE_ARN, &manifest_pcr3)
					.is_ok()
			);
			match check_pcr3_preimage_against_manifest(ROLE_ARN, &[4u8; 48]) {
				Err(Error::Pcr3PreimageDoesNotMatchManifest {
					manifest_pcr3,
					file_pcr3,
				}) => {
					assert_eq!(manifest_pcr3, qos_hex::encode(&[4u8; 48]));
					assert_eq!(file_pcr3, EXPECTED_PCR3_HEX);
				}
				other => panic!("unexpected result: {other:?}"),
			}
		}
	}

	mod json_to_borsh {
		use std::fs;

		use borsh::BorshDeserialize;
		use qos_core::protocol::services::boot::{
			ManifestEnvelopeV2, ManifestV2, ManifestVersion, PivotConfigV2,
			PivotEnv,
		};

		use super::*;
		use crate::cli::DisplayType;

		#[test]
		fn converts_manifest_json_to_borsh() {
			let Setup { manifest, .. } = setup();

			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_manifest.json");
			let borsh_path = temp_dir.join("test_manifest.borsh");

			// Write manifest as JSON
			let json_bytes = serde_json::to_vec(&manifest).unwrap();
			fs::write(&json_path, &json_bytes).unwrap();

			// Convert to borsh
			super::super::json_to_borsh(
				&DisplayType::Manifest,
				&json_path,
				&borsh_path,
			)
			.unwrap();

			// Read back and verify
			let borsh_bytes = fs::read(&borsh_path).unwrap();
			let decoded = Manifest::try_from_slice(&borsh_bytes).unwrap();
			assert_eq!(decoded, *v1_manifest(&manifest));

			// Cleanup
			let _ = fs::remove_file(&json_path);
			let _ = fs::remove_file(&borsh_path);
		}

		#[test]
		fn converts_manifest_envelope_json_to_borsh() {
			let Setup { manifest_envelope, .. } = setup();

			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_manifest_envelope.json");
			let borsh_path = temp_dir.join("test_manifest_envelope.borsh");

			// Write manifest envelope as JSON
			let json_bytes = serde_json::to_vec(&manifest_envelope).unwrap();
			fs::write(&json_path, &json_bytes).unwrap();

			// Convert to borsh
			super::super::json_to_borsh(
				&DisplayType::ManifestEnvelope,
				&json_path,
				&borsh_path,
			)
			.unwrap();

			// Read back and verify
			let borsh_bytes = fs::read(&borsh_path).unwrap();
			let decoded =
				ManifestEnvelope::try_from_slice(&borsh_bytes).unwrap();
			assert_eq!(decoded, *v1_manifest_envelope(&manifest_envelope));

			// Cleanup
			let _ = fs::remove_file(&json_path);
			let _ = fs::remove_file(&borsh_path);
		}

		#[test]
		fn genesis_output_returns_error() {
			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_genesis.json");
			let borsh_path = temp_dir.join("test_genesis.borsh");

			// Create a dummy file
			fs::write(&json_path, b"{}").unwrap();

			// Should return an error for GenesisOutput
			let result = super::super::json_to_borsh(
				&DisplayType::GenesisOutput,
				&json_path,
				&borsh_path,
			);
			assert!(result.is_err());

			// Cleanup
			let _ = fs::remove_file(&json_path);
		}

		#[test]
		fn rejects_v2_json_manifest() {
			let Setup { manifest, .. } = setup();
			let manifest = v1_manifest(&manifest).clone();
			let temp_dir = std::env::temp_dir();
			let json_path =
				PathWrapper::from(temp_dir.join("test_manifest_v2.json"));
			let borsh_path =
				PathWrapper::from(temp_dir.join("test_manifest_v2.borsh"));
			let v2 = ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: manifest.manifest_set,
				share_set: manifest.share_set,
				enclave: manifest.enclave,
				dns: None,
			};
			fs::write(&json_path, qos_json::to_vec(&v2).unwrap()).unwrap();

			let result = super::super::json_to_borsh(
				&DisplayType::Manifest,
				&json_path,
				&borsh_path,
			);

			assert!(matches!(
				result,
				Err(super::super::Error::ManifestV2NotConvertibleToBorsh)
			));
		}

		#[test]
		fn rejects_v2_json_manifest_envelope() {
			let Setup { manifest_envelope, .. } = setup();
			let manifest_envelope = v1_manifest_envelope(&manifest_envelope);
			let manifest = manifest_envelope.manifest.clone();
			let temp_dir = std::env::temp_dir();
			let json_path = PathWrapper::from(
				temp_dir.join("test_manifest_envelope_v2.json"),
			);
			let borsh_path = PathWrapper::from(
				temp_dir.join("test_manifest_envelope_v2.borsh"),
			);
			let v2_manifest = ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: manifest.manifest_set,
				share_set: manifest.share_set,
				enclave: manifest.enclave,
				dns: None,
			};
			let v2_envelope = ManifestEnvelopeV2 {
				manifest: v2_manifest,
				manifest_set_approvals: manifest_envelope
					.manifest_set_approvals
					.clone(),
				share_set_approvals: manifest_envelope
					.share_set_approvals
					.clone(),
			};
			fs::write(&json_path, qos_json::to_vec(&v2_envelope).unwrap())
				.unwrap();

			let result = super::super::json_to_borsh(
				&DisplayType::ManifestEnvelope,
				&json_path,
				&borsh_path,
			);

			assert!(matches!(
				result,
				Err(super::super::Error::ManifestV2NotConvertibleToBorsh)
			));
		}
	}

	#[test]
	fn find_file_paths_ignores_dot_underscore_files() {
		let dir = std::env::temp_dir().join("find_file_paths_dot_underscore");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();

		// Create a normal file and a macOS dot-underscore resource fork file
		std::fs::write(dir.join("alice.pub"), b"key").unwrap();
		std::fs::write(dir.join("._alice.pub"), b"junk").unwrap();

		let paths = super::find_file_paths(&dir);
		let names: Vec<_> = paths
			.iter()
			.map(|p| p.file_name().unwrap().to_str().unwrap())
			.collect();

		assert_eq!(names, vec!["alice.pub"]);

		let _ = std::fs::remove_dir_all(&dir);
	}
}
