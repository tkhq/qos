use crate::{
	CoseKey, Error, Signature,
	alg::KeyUse,
	derive::{EPHEMERAL_LABEL, QUORUM_LABEL, derive},
	domain::SigningDomain,
	key_id::{EphemeralKeyId, QuorumKeyId, SigningKeyId},
	seed::{EphemeralSeed, QuorumSeed},
	signature::signing_input,
};
#[cfg(feature = "client")]
use crate::{OperatorKeyId, derive::OPERATOR_LABEL, seed::OperatorSeed};
use qos_crypto::ml_dsa::{self, SigningKey};
use std::fmt::{self, Debug, Formatter};
use zeroize::Zeroizing;

mod app;
mod target;
pub use app::{AppDecryptionKey, AppEncryptionKey, AppKeyName, AppSigningKeys};
pub use target::{OneTimeDecryptionKey, SignedTarget, VerifiedTarget};

/// The public key of a signing role.
#[derive(Clone)]
pub struct VerifyingKey<Id: SigningKeyId> {
	key: ml_dsa::VerifyingKey,
	id: Id,
}

impl<Id: SigningKeyId> VerifyingKey<Id> {
	fn derive(
		seed: &[u8; 32],
		label: &[u8],
	) -> Result<(SigningKey, Self), Error> {
		let signing_seed = derive(seed, label)?;
		Ok(Self::from_signing_seed(&signing_seed))
	}

	fn from_signing_seed(seed: &[u8; 32]) -> (SigningKey, Self) {
		let signing = SigningKey::from_seed(seed);
		let key = signing.verifying_key();
		let id = Id::from_ml_dsa(&key);
		(signing, Self { key, id })
	}

	/// Load a key that must match the trusted `id`.
	///
	/// # Errors
	///
	/// Rejects invalid records, mismatched IDs and legacy P-256 keys.
	/// For legacy keys, use [`crate::legacy::quorum_key_p256`].
	pub fn from_pinned(id: &Id, record: &[u8]) -> Result<Self, Error> {
		if id.key_id().suite().supports(KeyUse::LegacyP256) {
			return Err(Error::WrongSuite);
		}
		let CoseKey::MlDsa87(key) = CoseKey::parse(record, id.key_id())? else {
			return Err(Error::WrongSuite);
		};
		Ok(Self { key, id: *id })
	}

	/// The key ID.
	#[must_use]
	pub fn id(&self) -> Id {
		self.id
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		CoseKey::MlDsa87(self.key.clone()).to_cbor()
	}

	/// Verify a signature made with this key for `domain`.
	///
	/// # Errors
	///
	/// Returns an error if the signature is invalid for this key, message or
	/// domain.
	pub fn verify(
		&self,
		domain: SigningDomain<Id>,
		msg: &[u8],
		sig: &Signature,
	) -> Result<(), Error> {
		let signature = sig.signature_for(&self.id)?;
		let input = signing_input(&self.id, domain, msg);
		self.key.verify(&input, signature).map_err(|_| Error::Signature)
	}
}

impl<Id: SigningKeyId> PartialEq for VerifyingKey<Id> {
	fn eq(&self, other: &Self) -> bool {
		self.id == other.id
	}
}

impl<Id: SigningKeyId> Eq for VerifyingKey<Id> {}

impl<Id: SigningKeyId> Debug for VerifyingKey<Id> {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifyingKey").field(self.id.key_id()).finish()
	}
}

impl QuorumSeed {
	/// Derive the quorum verification key and zeroize the seed.
	///
	/// # Errors
	///
	/// Fails only if HKDF expansion fails.
	pub fn verifying_key(self) -> Result<VerifyingKey<QuorumKeyId>, Error> {
		VerifyingKey::derive(self.as_bytes(), QUORUM_LABEL)
			.map(|(_, public)| public)
	}
}

/// The per-boot ephemeral auth key.
pub struct EphemeralKeys {
	signing: SigningKey,
	public: VerifyingKey<EphemeralKeyId>,
}

impl EphemeralKeys {
	/// Generate a fresh in-memory key for provisioning.
	///
	/// # Errors
	///
	/// Returns an error if randomness or derivation fails.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(&mut seed[..]).map_err(|_| Error::Crypto)?;
		Self::derive(&seed)
	}

	/// Derive the ephemeral auth key.
	///
	/// # Errors
	///
	/// Fails only if HKDF expansion fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: EphemeralSeed) -> Result<Self, Error> {
		Self::derive(seed.as_bytes())
	}

	fn derive(seed: &[u8; 32]) -> Result<Self, Error> {
		let (signing, public) = VerifyingKey::derive(seed, EPHEMERAL_LABEL)?;
		Ok(Self { signing, public })
	}

	/// The ephemeral auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<EphemeralKeyId> {
		&self.public
	}
}

/// The operator auth key.
#[cfg(feature = "client")]
pub struct OperatorKeys {
	signing: SigningKey,
	public: VerifyingKey<OperatorKeyId>,
}

#[cfg(feature = "client")]
impl OperatorKeys {
	/// Derive the operator auth key.
	///
	/// # Errors
	///
	/// Fails only if HKDF expansion fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: OperatorSeed) -> Result<Self, Error> {
		let (signing, public) =
			VerifyingKey::derive(seed.as_bytes(), OPERATOR_LABEL)?;
		Ok(Self { signing, public })
	}

	/// The operator auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<OperatorKeyId> {
		&self.public
	}

	/// Sign `msg` for `domain`.
	///
	/// # Errors
	///
	/// Fails if OS randomness is unavailable.
	pub fn sign(
		&self,
		domain: SigningDomain<OperatorKeyId>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		sign(&self.signing, &self.public.id, domain, msg)
	}
}

fn sign<Id: SigningKeyId>(
	signing: &SigningKey,
	id: &Id,
	domain: SigningDomain<Id>,
	msg: &[u8],
) -> Result<Signature, Error> {
	let input = signing_input(id, domain, msg);
	Ok(Signature::new(id, signing.sign(&input).map_err(|_| Error::Crypto)?))
}

redacted_debug!(EphemeralKeys);
#[cfg(feature = "client")]
redacted_debug!(OperatorKeys);
