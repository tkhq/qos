//! App keys: long-lived keys that QOS derives from the quorum seed for the
//! names a manifest declares, and hands to the pivot one seed file each.

use super::{VerifyingKey, sign};
use crate::{
	AppEncryptionKeyId, AppKeyId, CoseKey, Envelope, Error, Signature,
	TypedKeyId,
	derive::{app_label, derive},
	domain::{AppEncryptionDomain, SigningDomain},
	envelope::hpke_info,
	seed::{AppDecryptionSeed, AppSigningSeed, QuorumSeed},
};
use qos_crypto::{
	hpke::{DecapsulationKey, EncapsulationKey},
	ml_dsa::SigningKey,
};
use std::{
	fmt::{self, Debug, Display, Formatter},
	path::Path,
	str::FromStr,
};
use zeroize::Zeroizing;

const MAX_NAME_LEN: usize = 32;

/// An app key name: 1 to 32 bytes of `[a-z0-9-]` that starts with a letter
/// and does not end with `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppKeyName(String);

impl AppKeyName {
	/// The name.
	#[must_use]
	pub fn as_str(&self) -> &str {
		&self.0
	}
}

impl FromStr for AppKeyName {
	type Err = Error;

	fn from_str(name: &str) -> Result<Self, Error> {
		let bytes = name.as_bytes();
		let valid = (1..=MAX_NAME_LEN).contains(&bytes.len())
			&& bytes.first().is_some_and(u8::is_ascii_lowercase)
			&& bytes.last() != Some(&b'-')
			&& bytes.iter().all(|b| {
				b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'
			});
		if valid { Ok(Self(name.to_owned())) } else { Err(Error::AppKeyName) }
	}
}

impl TryFrom<String> for AppKeyName {
	type Error = Error;

	fn try_from(name: String) -> Result<Self, Error> {
		name.parse()
	}
}

impl Display for AppKeyName {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.write_str(&self.0)
	}
}

impl QuorumSeed {
	/// Derive the seed of the signing key named `name`.
	///
	/// # Errors
	///
	/// Fails only if HKDF expansion fails.
	pub fn app_signing_seed(
		&self,
		name: &AppKeyName,
	) -> Result<AppSigningSeed, Error> {
		let seed =
			derive(self.as_bytes(), &app_label(name.as_str(), "ml-dsa-87"))?;
		Ok(AppSigningSeed::from_derived(&seed))
	}

	/// Derive the seed of the decryption key named `name`.
	///
	/// # Errors
	///
	/// Fails only if HKDF expansion fails.
	pub fn app_decryption_seed(
		&self,
		name: &AppKeyName,
	) -> Result<AppDecryptionSeed, Error> {
		let seed = derive(self.as_bytes(), &app_label(name.as_str(), "hpke"))?;
		Ok(AppDecryptionSeed::from_derived(&seed))
	}
}

/// An app signing key.
pub struct AppSigningKeys {
	signing: SigningKey,
	public: VerifyingKey<AppKeyId>,
}

impl AppSigningKeys {
	/// Load the key from its seed.
	#[must_use]
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: AppSigningSeed) -> Self {
		let (signing, public) =
			VerifyingKey::from_signing_seed(seed.as_bytes());
		Self { signing, public }
	}

	/// Load the key from the seed file QOS wrote for the pivot.
	///
	/// # Errors
	///
	/// Returns an error if the file cannot be read or is not an app signing
	/// seed file.
	pub fn from_seed_file(path: impl AsRef<Path>) -> Result<Self, Error> {
		AppSigningSeed::from_file(path).map(Self::from_seed)
	}

	/// The public key.
	#[must_use]
	pub fn public_key(&self) -> &VerifyingKey<AppKeyId> {
		&self.public
	}

	/// Sign `msg` for the app `domain`.
	///
	/// # Errors
	///
	/// Fails if OS randomness is unavailable.
	pub fn sign(
		&self,
		domain: SigningDomain<AppKeyId>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		sign(&self.signing, &self.public.id, domain, msg)
	}
}

/// An app's long-lived encryption public key.
#[derive(Clone, PartialEq, Eq)]
pub struct AppEncryptionKey {
	key: EncapsulationKey,
	id: AppEncryptionKeyId,
}

impl AppEncryptionKey {
	/// Load a key that must match the trusted `id`.
	///
	/// # Errors
	///
	/// Rejects invalid records, mismatched IDs and other suites.
	pub fn from_pinned(
		id: &AppEncryptionKeyId,
		record: &[u8],
	) -> Result<Self, Error> {
		let CoseKey::MlKem1024P384Hpke(key) =
			CoseKey::parse(record, id.key_id())?
		else {
			return Err(Error::WrongSuite);
		};
		Ok(Self { key, id: *id })
	}

	/// The key ID.
	#[must_use]
	pub fn id(&self) -> AppEncryptionKeyId {
		self.id
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		CoseKey::MlKem1024P384Hpke(self.key.clone()).to_cbor()
	}

	/// Encrypt `plaintext` to this key for `domain`, bound to `aad`.
	///
	/// # Errors
	///
	/// Returns an error if the plaintext exceeds the suite's size limit or
	/// encryption fails.
	pub fn encrypt(
		&self,
		domain: AppEncryptionDomain,
		aad: &[u8],
		plaintext: &[u8],
	) -> Result<Envelope, Error> {
		let info = hpke_info(&self.id, domain.label());
		let sealed =
			self.key.seal(&info, aad, plaintext).map_err(|_| Error::Crypto)?;
		Ok(Envelope::new(&self.id, sealed))
	}
}

impl Debug for AppEncryptionKey {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("AppEncryptionKey").field(self.id.key_id()).finish()
	}
}

/// An app's long-lived decryption key. Unlike a one-time key it opens any
/// number of envelopes, so the app must authorize senders itself.
pub struct AppDecryptionKey {
	key: DecapsulationKey,
	public: AppEncryptionKey,
}

impl AppDecryptionKey {
	/// Load the key from its seed.
	///
	/// # Errors
	///
	/// Fails if the seed does not make a valid key.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: AppDecryptionSeed) -> Result<Self, Error> {
		let key = DecapsulationKey::from_seed(seed.as_bytes())
			.map_err(|_| Error::Crypto)?;
		let public = key.public_key();
		let id = AppEncryptionKeyId::from_hpke(&public);
		Ok(Self { key, public: AppEncryptionKey { key: public, id } })
	}

	/// Load the key from the seed file QOS wrote for the pivot.
	///
	/// # Errors
	///
	/// Returns an error if the file cannot be read or is not an app
	/// decryption seed file.
	pub fn from_seed_file(path: impl AsRef<Path>) -> Result<Self, Error> {
		AppDecryptionSeed::from_file(path).and_then(Self::from_seed)
	}

	/// The public key.
	#[must_use]
	pub fn public_key(&self) -> &AppEncryptionKey {
		&self.public
	}

	/// Open an envelope sealed to this key for `domain` and `aad`.
	///
	/// # Errors
	///
	/// Returns an error if the envelope is for another key, domain or AAD,
	/// or was changed.
	pub fn decrypt(
		&self,
		domain: AppEncryptionDomain,
		aad: &[u8],
		envelope: &Envelope,
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let sealed = envelope.sealed_for_recipient(&self.public.id)?;
		let info = hpke_info(&self.public.id, domain.label());
		self.key.open(&info, aad, sealed).map_err(|_| Error::Decryption)
	}
}

redacted_debug!(AppSigningKeys, AppDecryptionKey);
