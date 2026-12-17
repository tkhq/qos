//! App keys that a v3 manifest declares. Once the enclave holds the quorum
//! seed it derives each one, writes its seed file for the pivot to
//! `<app_keys>/<name>.<kind>.seed` beside the quorum key file, and attests the
//! public keys on request.

use qos_hex::base64url;
use qos_key_set::{
	AppDecryptionKey, AppKeyName, AppSigningKeys, seed::QuorumSeed,
};
use qos_p256::P256Pair;
use zeroize::Zeroizing;

use crate::protocol::{
	ProtocolError,
	services::boot::{AppKeyKind, AppKeyV3, manifest::canonical_json_hash},
};

/// A derived app public key, as [`crate::protocol::msg::ProtocolMsg::AppKeysResponse`]
/// lists it.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	serde::Serialize,
	serde::Deserialize,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct AppPublicKey {
	/// The declared name.
	pub name: String,
	/// The declared kind.
	pub kind: AppKeyKind,
	/// The key id in text form: `ml-dsa-87:…` for a signing key and
	/// `ml-kem-1024-p384:…` for an encryption key.
	pub key_id: String,
	/// The public key as base64url of a CBOR COSE key record.
	pub key: String,
}

/// The attestation document `nonce` that commits to `keys` for the manifest
/// `manifest_hash`: the SHA-256 of the canonical JSON object
/// `{"appKeys":keys,"domain":"qos-app-keys-v1","manifestHash":hex}`.
#[must_use]
pub fn app_keys_commitment(
	manifest_hash: &[u8; 32],
	keys: &[AppPublicKey],
) -> [u8; 32] {
	#[derive(serde::Serialize)]
	#[serde(rename_all = "camelCase")]
	struct Commitment<'a> {
		app_keys: &'a [AppPublicKey],
		domain: &'static str,
		manifest_hash: String,
	}
	canonical_json_hash(&Commitment {
		app_keys: keys,
		domain: "qos-app-keys-v1",
		manifest_hash: qos_hex::encode(manifest_hash),
	})
}

/// The seed file name of an app key: `<name>.<kind>.seed`.
#[must_use]
pub fn app_key_file_name(name: &AppKeyName, kind: AppKeyKind) -> String {
	format!("{name}.{}.seed", kind.as_str())
}

/// An app key's seed file name and contents, and its public key.
pub(crate) struct DerivedAppKey {
	pub file_name: String,
	pub contents: Zeroizing<String>,
	pub public: AppPublicKey,
}

/// Derive `keys` from the quorum seed of `quorum`.
pub(crate) fn derive_app_keys(
	quorum: &P256Pair,
	keys: &[AppKeyV3],
) -> Result<Vec<DerivedAppKey>, ProtocolError> {
	fn crypto<E>(_: E) -> ProtocolError {
		ProtocolError::KeySetCrypto
	}
	if keys.is_empty() {
		return Ok(Vec::new());
	}
	let hex = Zeroizing::new(qos_hex::encode(&quorum.to_master_seed()[..]));
	let seed = QuorumSeed::from_file_contents(&hex).map_err(crypto)?;
	keys.iter()
		.map(|AppKeyV3 { name, kind }| {
			let (contents, key_id, record) = match kind {
				AppKeyKind::Signing => {
					let seed = seed.app_signing_seed(name).map_err(crypto)?;
					let contents = seed.to_file_contents();
					let keys = AppSigningKeys::from_seed(seed);
					let public = keys.public_key();
					(contents, public.id().to_string(), public.to_cbor())
				}
				AppKeyKind::Encryption => {
					let seed =
						seed.app_decryption_seed(name).map_err(crypto)?;
					let contents = seed.to_file_contents();
					let key =
						AppDecryptionKey::from_seed(seed).map_err(crypto)?;
					let public = key.public_key();
					(contents, public.id().to_string(), public.to_cbor())
				}
			};
			Ok(DerivedAppKey {
				file_name: app_key_file_name(name, *kind),
				contents,
				public: AppPublicKey {
					name: name.to_string(),
					kind: *kind,
					key_id,
					key: base64url::encode(&record),
				},
			})
		})
		.collect()
}
