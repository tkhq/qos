use super::{EphemeralKeys, VerifyingKey, sign};
use crate::{
	CoseKey, Envelope, EphemeralKeyId, Error, ObjectType, OneTimeTargetKeyId,
	Signature, TypedKeyId,
	cbor::{self, Value},
	domain::{ENCRYPTION_TARGET, EncryptionDomain, domain_record},
	envelope::hpke_info,
};
use qos_crypto::hpke::{DecapsulationKey, EncapsulationKey};
use std::fmt::{self, Debug, Formatter};
use zeroize::Zeroizing;

impl EphemeralKeys {
	/// Make a signed one-time target for `domain` and `binding`.
	///
	/// # Errors
	///
	/// Returns an error if key generation or signing fails.
	pub fn new_target(
		&self,
		domain: EncryptionDomain,
		binding: &[u8; 32],
	) -> Result<(OneTimeDecryptionKey, SignedTarget), Error> {
		let key = DecapsulationKey::generate().map_err(|_| Error::Crypto)?;
		let public = key.public_key();
		let kid = OneTimeTargetKeyId::from_hpke(&public);
		let signature = sign(
			&self.signing,
			&self.public.id,
			ENCRYPTION_TARGET,
			&target_value(domain, &public, binding).encode(),
		)?;
		let aad = target_aad(binding, &self.public.id);
		let target =
			SignedTarget { domain, key: public, binding: *binding, signature };
		Ok((OneTimeDecryptionKey::new(key, kid, domain, aad), target))
	}
}

/// A one-time encryption target verified for a specific domain and binding.
pub struct VerifiedTarget {
	key: EncapsulationKey,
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

	/// Encrypt for the verified domain, binding and signer.
	///
	/// # Errors
	///
	/// Returns an error if the plaintext exceeds the suite's size limit or
	/// encryption fails.
	pub fn encrypt(self, plaintext: &[u8]) -> Result<Envelope, Error> {
		let info = hpke_info(&self.kid, self.domain);
		let sealed = self
			.key
			.seal(&info, &self.aad, plaintext)
			.map_err(|_| Error::Crypto)?;
		Ok(Envelope::new(&self.kid, sealed))
	}
}

impl Debug for VerifiedTarget {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifiedTarget").field(self.kid.key_id()).finish()
	}
}

redacted_debug!(OneTimeDecryptionKey);

/// A one-time decapsulation key for a single envelope and domain.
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
		let sealed = envelope.sealed_for_recipient(&self.kid)?;
		let info = hpke_info(&self.kid, self.domain);
		self.key.open(&info, &self.aad, sealed).map_err(|_| Error::Decryption)
	}
}

/// A signed one-time encryption target. Call [`SignedTarget::verify`] before use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTarget {
	domain: EncryptionDomain,
	key: EncapsulationKey,
	binding: [u8; 32],
	signature: Signature,
}

fn target_value<'a>(
	domain: EncryptionDomain,
	key: &EncapsulationKey,
	binding: &'a [u8; 32],
) -> Value<'a> {
	Value::record(
		ObjectType::Target,
		[
			domain_record(domain.label()),
			CoseKey::MlKem1024P384Hpke(key.clone()).record(),
			Value::Bytes(binding),
		],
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
		let (CoseKey::MlKem1024P384Hpke(key), _) = CoseKey::from_record(key)?
		else {
			return Err(Error::Target);
		};
		Ok(Self {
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
				self.signature.record(),
			],
		)
		.encode()
	}

	/// Check the signature, domain and binding.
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
			kid: OneTimeTargetKeyId::from_hpke(&self.key),
			domain,
			aad: target_aad(binding, &auth_key.id()),
		})
	}
}
