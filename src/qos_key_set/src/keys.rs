#[cfg(feature = "client")]
use crate::OperatorKeyId;
use crate::{
	CoseKey, Envelope, Error, ObjectType, Signature,
	alg::KeyUse,
	cbor::{self, Value},
	derive::{Label, derive},
	domain::{ENCRYPTION_TARGET, EncryptionDomain, SigningDomain},
	envelope::hpke_info,
	hpke::{self, DecapsulationKey},
	key_id::{
		EphemeralKeyId, OneTimeTargetKeyId, QuorumKeyId, SigningKeyId,
		TypedKeyId,
	},
	ml_dsa::{self, SigningKey},
	seed::{EphemeralSeed, QuorumSeed},
	signature::signing_input,
};
use std::fmt;
use zeroize::Zeroizing;

/// The public key of a signing role.
#[derive(Clone)]
pub struct VerifyingKey<Id: SigningKeyId> {
	key: CoseKey,
	id: Id,
}

impl<Id: SigningKeyId> VerifyingKey<Id> {
	/// Load a key against a trusted ID. The ID type determines the signing role.
	///
	/// # Errors
	///
	/// Rejects invalid records, mismatched IDs and legacy P-256 keys.
	/// For legacy keys, use [`crate::legacy::quorum_key_p256`].
	pub fn from_pinned(id: &Id, record: &[u8]) -> Result<Self, Error> {
		if id.key_id().suite().supports(KeyUse::LegacyP256) {
			return Err(Error::WrongSuite);
		}
		let key = CoseKey::parse(record, id.key_id())?;
		Ok(Self { key, id: *id })
	}

	/// The key id.
	#[must_use]
	pub fn id(&self) -> Id {
		self.id
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.key.to_cbor()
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
		let signature = sig.bytes_for(&self.id)?;
		let input = signing_input(&self.id, domain, msg);
		ml_dsa::verify(&self.key, &input, signature)
	}
}

impl<Id: SigningKeyId> PartialEq for VerifyingKey<Id> {
	fn eq(&self, other: &Self) -> bool {
		self.id == other.id
	}
}

impl<Id: SigningKeyId> Eq for VerifyingKey<Id> {}

impl<Id: SigningKeyId> fmt::Debug for VerifyingKey<Id> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifyingKey").field(self.id.key_id()).finish()
	}
}

/// A one-time encryption target verified for a specific domain and binding.
pub struct VerifiedTarget {
	key: CoseKey,
	kid: OneTimeTargetKeyId,
	domain: EncryptionDomain,
	aad: Vec<u8>,
}

fn target_aad(binding: &[u8; 32], signer: &EphemeralKeyId) -> Vec<u8> {
	[binding.as_slice(), &signer.to_cbor()].concat()
}

impl VerifiedTarget {
	/// The key id.
	#[must_use]
	pub fn id(&self) -> OneTimeTargetKeyId {
		self.kid
	}

	/// Encrypt for the verified domain, authenticating the target's binding
	/// and the signer's key ID. Each attempt consumes this verified target.
	///
	/// # Errors
	///
	/// Returns an error if the plaintext exceeds the suite's size limit or
	/// encryption fails.
	pub fn encrypt(self, plaintext: &[u8]) -> Result<Envelope, Error> {
		let info = hpke_info(&self.kid, self.domain);
		let (enc, ciphertext) =
			hpke::seal(&self.key, &info, &self.aad, plaintext)?;
		Ok(Envelope::new(&self.kid, &enc, ciphertext))
	}
}

impl fmt::Debug for VerifiedTarget {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifiedTarget").field(self.kid.key_id()).finish()
	}
}

struct Holder<Id: SigningKeyId> {
	signing: SigningKey,
	public: VerifyingKey<Id>,
}

impl<Id: SigningKeyId> Holder<Id> {
	fn new(seed: &[u8; 32], label: Label) -> Result<Self, Error> {
		let signing_seed = derive(seed, label)?;
		let signing = SigningKey::from_seed(&signing_seed);
		let key = signing.public_key();
		let id = Id::try_from(key.key_id())?;
		let public = VerifyingKey { key, id };
		Ok(Self { signing, public })
	}

	fn sign(
		&self,
		domain: SigningDomain<Id>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		let id = &self.public.id;
		let input = signing_input(id, domain, msg);
		Ok(Signature::new(id, self.signing.sign(&input)?))
	}
}

impl QuorumSeed {
	/// Derive the quorum verification key and zeroize the seed.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	pub fn verifying_key(self) -> Result<VerifyingKey<QuorumKeyId>, Error> {
		Holder::new(self.as_bytes(), Label::QuorumMlDsa87)
			.map(|holder| holder.public)
	}

	/// Check that the seed derives the quorum key with the `expected` ID,
	/// such as a forwarded seed against the ID pinned in the manifest.
	///
	/// # Errors
	///
	/// Returns [`Error::KeyId`] if the seed derives a different key, or an
	/// error if key derivation fails.
	pub fn check_id(&self, expected: &QuorumKeyId) -> Result<(), Error> {
		let holder: Holder<QuorumKeyId> =
			Holder::new(self.as_bytes(), Label::QuorumMlDsa87)?;
		if holder.public.id() == *expected { Ok(()) } else { Err(Error::KeyId) }
	}
}

/// The per-boot ephemeral auth key.
pub struct EphemeralKeys(Holder<EphemeralKeyId>);

impl EphemeralKeys {
	/// Generate a fresh in-memory key for provisioning.
	///
	/// # Errors
	///
	/// Returns an error if randomness or derivation fails.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(&mut seed[..]).map_err(|_| Error::Crypto)?;
		Holder::new(&seed, Label::EphemeralMlDsa87).map(Self)
	}

	/// Derive the ephemeral auth key.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: EphemeralSeed) -> Result<Self, Error> {
		Holder::new(seed.as_bytes(), Label::EphemeralMlDsa87).map(Self)
	}

	/// The ephemeral auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<EphemeralKeyId> {
		&self.0.public
	}

	/// Make a one-time encryption target for `domain`, tied to the 32-byte
	/// `binding` and signed by the auth key.
	///
	/// # Errors
	///
	/// Returns an error if key generation or signing fails.
	pub fn new_target(
		&self,
		domain: EncryptionDomain,
		binding: &[u8; 32],
	) -> Result<(OneTimeDecryptionKey, SignedTarget), Error> {
		let key = DecapsulationKey::generate()?;
		let public = key.public_key();
		let kid = OneTimeTargetKeyId::try_from(public.key_id())?;
		let signature = self.0.sign(
			ENCRYPTION_TARGET,
			&target_value(domain, &public, binding).encode(),
		)?;
		let aad = target_aad(binding, &self.0.public.id);
		let target = SignedTarget {
			domain,
			key: public,
			kid,
			binding: *binding,
			signature,
		};
		Ok((OneTimeDecryptionKey::new(key, kid, domain, aad), target))
	}
}

/// The operator auth key.
#[cfg(feature = "client")]
pub struct OperatorKeys(Holder<OperatorKeyId>);

#[cfg(feature = "client")]
impl OperatorKeys {
	/// Derive the operator auth key.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: crate::seed::OperatorSeed) -> Result<Self, Error> {
		Holder::new(seed.as_bytes(), Label::OperatorMlDsa87).map(Self)
	}

	/// The operator auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<OperatorKeyId> {
		&self.0.public
	}

	/// Sign `msg` for `domain`.
	///
	/// # Errors
	///
	/// Returns an error if signing fails.
	pub fn sign(
		&self,
		domain: SigningDomain<OperatorKeyId>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		self.0.sign(domain, msg)
	}
}

redacted_debug!(EphemeralKeys, OneTimeDecryptionKey);
#[cfg(feature = "client")]
redacted_debug!(OperatorKeys);

/// A one-time decapsulation key for a single envelope and domain.
/// It is never serialized, and decrypting consumes it.
pub struct OneTimeDecryptionKey {
	key: DecapsulationKey,
	kid: OneTimeTargetKeyId,
	domain: EncryptionDomain,
	aad: Vec<u8>,
}

impl OneTimeDecryptionKey {
	pub(crate) fn new(
		key: DecapsulationKey,
		kid: OneTimeTargetKeyId,
		domain: EncryptionDomain,
		aad: Vec<u8>,
	) -> Self {
		Self { key, kid, domain, aad }
	}

	/// Open the one envelope this key receives.
	///
	/// # Errors
	///
	/// Returns an error if the envelope cannot be authenticated and
	/// decrypted for this target.
	pub fn decrypt(
		self,
		envelope: &Envelope,
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let (enc, ciphertext) = envelope.parts_for_recipient(&self.kid)?;
		let info = hpke_info(&self.kid, self.domain);
		self.key.open(enc, &info, &self.aad, ciphertext)
	}
}

/// A signed one-time encryption target. Call [`SignedTarget::verify`] before use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTarget {
	domain: EncryptionDomain,
	key: CoseKey,
	kid: OneTimeTargetKeyId,
	binding: [u8; 32],
	signature: Signature,
}

fn target_value<'a>(
	domain: EncryptionDomain,
	key: &'a CoseKey,
	binding: &'a [u8; 32],
) -> Value<'a> {
	Value::record(
		ObjectType::Target,
		[domain.record(), key.record(), Value::Bytes(binding)],
	)
}

impl SignedTarget {
	/// Parse a signed target record.
	///
	/// # Errors
	///
	/// Returns an error if the signed target is malformed or uses an
	/// unsupported domain or key.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [target, signature] = value.as_record(ObjectType::SignedTarget)?;
		let [domain, key, binding] = target.as_record(ObjectType::Target)?;
		let [label] = domain.as_record(ObjectType::Domain)?;
		let Value::Text(label) = label else { return Err(Error::Target) };
		let key = CoseKey::from_record(key)?;
		Ok(Self {
			kid: OneTimeTargetKeyId::try_from(key.key_id())
				.map_err(|_| Error::Target)?,
			domain: EncryptionDomain::from_label(label).ok_or(Error::Target)?,
			key,
			binding: binding.as_byte_array().ok_or(Error::Target)?,
			signature: Signature::from_record(signature)?,
		})
	}

	/// The signed target record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		Value::record(
			ObjectType::SignedTarget,
			[
				target_value(self.domain, &self.key, &self.binding),
				self.signature.record(&self.signature.protected_header()),
			],
		)
		.encode()
	}

	/// Check the target against the auth key that signed it, the domain the
	/// sender intends and the binding it expects, and return the target key.
	///
	/// # Errors
	///
	/// Returns an error if the signature is invalid for `auth_key` or the
	/// target's domain or binding differs from the expected value.
	pub fn verify(
		&self,
		auth_key: &VerifyingKey<EphemeralKeyId>,
		domain: EncryptionDomain,
		binding: &[u8; 32],
	) -> Result<VerifiedTarget, Error> {
		auth_key.verify(
			ENCRYPTION_TARGET,
			&target_value(self.domain, &self.key, &self.binding).encode(),
			&self.signature,
		)?;
		if self.domain != domain || self.binding != *binding {
			return Err(Error::Target);
		}
		Ok(VerifiedTarget {
			key: self.key.clone(),
			kid: self.kid,
			domain,
			aad: target_aad(binding, &auth_key.id()),
		})
	}
}
