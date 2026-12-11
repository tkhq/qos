use crate::{
	CoseKey, Envelope, EphemeralKeyIds, Error, ObjectType, Signature,
	alg::Suite,
	cbor::{self, Value},
	context::{
		self, ENCRYPTION_TARGET, EncryptContext, SignContext, target_context,
	},
	derive::{Label, derive},
	hpke::DecapsulationKey,
	key_id::{
		EphemeralKeyId, KemKeyId, MlDsa87KeyId, OperatorKeyId, QuorumKeyId,
		TypedKeyId,
	},
	ml_dsa::SigningKey,
	role::{Ephemeral, Quorum, SigningRole},
	seed::{EphemeralSeed, QuorumSeed},
};
use std::fmt;
use zeroize::Zeroizing;

/// The public key of a signing role.
pub struct VerifyingKey<R: SigningRole> {
	key: CoseKey,
	id: R::Id,
}

impl<R: SigningRole> VerifyingKey<R> {
	fn new(key: CoseKey, id: R::Id) -> Self {
		Self { key, id }
	}

	/// The key id.
	#[must_use]
	pub fn id(&self) -> R::Id {
		self.id
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.key.to_cbor()
	}

	/// This key's `coseKey` entry in a [`crate::KeyTable`], in QOS canonical
	/// JSON.
	#[must_use]
	pub fn key_table_entry(&self) -> String {
		format!(
			r#"{{"id":{{"id":"{}","type":"mlDsa87KeyId"}},"key":"{}","type":"coseKey"}}"#,
			self.id.key_id().digest_text(),
			crate::base64url::encode(&self.to_cbor())
		)
	}

	/// Verify a signature made with this key for `ctx`.
	///
	/// # Errors
	///
	/// Returns [`Error::Signature`] if the signature was not made by this key
	/// over `msg` for `ctx`.
	pub fn verify(
		&self,
		ctx: SignContext<R>,
		msg: &[u8],
		sig: &Signature,
	) -> Result<(), Error> {
		sig.verify(&self.key, self.id.key_id(), ctx, msg)
	}
}

impl<R: SigningRole> Clone for VerifyingKey<R> {
	fn clone(&self) -> Self {
		Self::new(self.key.clone(), self.id)
	}
}

impl<R: SigningRole> PartialEq for VerifyingKey<R> {
	fn eq(&self, other: &Self) -> bool {
		self.id == other.id
	}
}

impl<R: SigningRole> Eq for VerifyingKey<R> {}

impl<R: SigningRole> fmt::Debug for VerifyingKey<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifyingKey").field(self.id.key_id()).finish()
	}
}

/// The public key of a one-time encryption target. It comes only from
/// [`SignedTarget::verify`].
pub struct EncryptionKey {
	key: CoseKey,
	kid: KemKeyId,
	ctx: EncryptContext,
	aad: Vec<u8>,
}

/// The AAD of every envelope to a target: its binding ‖ the id record of the
/// auth key that signed it.
fn target_aad(binding: &[u8; 32], signer: &EphemeralKeyId) -> Vec<u8> {
	[binding.as_slice(), &signer.to_cbor()].concat()
}

impl EncryptionKey {
	/// The key id.
	#[must_use]
	pub fn id(&self) -> KemKeyId {
		self.kid
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.key.to_cbor()
	}

	/// Encrypt to this key for the context it was verified for. The AAD is
	/// the target's binding ‖ the id record of the auth key that signed it.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails or `plaintext` exceeds the AES-256-GCM limit.
	pub fn encrypt(&self, plaintext: &[u8]) -> Result<Envelope, Error> {
		Envelope::seal(&self.key, &self.kid, self.ctx, &self.aad, plaintext)
	}
}

impl fmt::Debug for EncryptionKey {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("EncryptionKey").field(self.kid.key_id()).finish()
	}
}

fn pinned<R: SigningRole>(
	id: &R::Id,
	key: &[u8],
) -> Result<VerifyingKey<R>, Error> {
	CoseKey::parse(key, id.key_id()).map(|key| VerifyingKey::new(key, *id))
}

/// The quorum public key, from its key record and the id the caller already
/// pins.
///
/// # Errors
///
/// Returns [`Error::WrongSuite`] for a legacy P-256 id (see
/// [`crate::legacy::quorum_key_p256`]), the errors of [`CoseKey::parse`]
/// for a record that does not parse strictly, and [`Error::KeyId`] if the
/// key does not hash to `pinned`.
pub fn quorum_key(
	pinned_id: &QuorumKeyId,
	key: &[u8],
) -> Result<VerifyingKey<Quorum>, Error> {
	if pinned_id.key_id().suite() != Suite::MlDsa87 {
		return Err(Error::WrongSuite);
	}
	pinned(pinned_id, key)
}

/// An operator auth key, from its key record and the id a manifest holds.
///
/// # Errors
///
/// Returns the errors of [`CoseKey::parse`] for a record that does not
/// parse strictly, and [`Error::KeyId`] if the key does not hash to
/// `pinned`.
pub fn operator_key(
	pinned_id: &OperatorKeyId,
	key: &[u8],
) -> Result<VerifyingKey<crate::role::Operator>, Error> {
	pinned(pinned_id, key)
}

/// An ephemeral auth key, from its key record and the id an attestation document
/// holds.
///
/// # Errors
///
/// Returns the errors of [`CoseKey::parse`] for a record that does not
/// parse strictly, and [`Error::KeyId`] if the key does not hash to
/// `pinned`.
pub fn attested_ephemeral(
	pinned_id: &EphemeralKeyId,
	key: &[u8],
) -> Result<VerifyingKey<Ephemeral>, Error> {
	pinned(pinned_id, key)
}

struct Holder<R: SigningRole> {
	signing: SigningKey,
	public: VerifyingKey<R>,
}

impl<R: SigningRole<Id: MlDsa87KeyId>> Holder<R> {
	fn new(seed: &[u8; 32], label: Label) -> Result<Self, Error> {
		let xi = derive(seed, label);
		let signing = SigningKey::from_xi(&xi)?;
		let (key, id) = R::Id::public(&signing);
		let public = VerifyingKey::new(key, id);
		Ok(Self { signing, public })
	}
}

impl<R: SigningRole> Holder<R> {
	fn sign(
		&self,
		ctx: SignContext<R>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		Signature::sign(&self.signing, self.public.id.key_id(), ctx, msg)
	}
}

/// The quorum key holder: the ML-DSA-87 quorum key from the quorum seed.
pub struct QuorumKeys(Holder<Quorum>);

impl QuorumKeys {
	/// Derive the quorum key.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: QuorumSeed) -> Result<Self, Error> {
		Holder::new(seed.as_bytes(), Label::QuorumMlDsa87).map(Self)
	}

	/// The quorum public key.
	#[must_use]
	pub fn quorum_key(&self) -> &VerifyingKey<Quorum> {
		&self.0.public
	}

	/// Sign `msg` for `ctx`.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if AWS-LC reports a signing failure. If the
	/// operating system random generator fails, AWS-LC aborts the process
	/// instead of returning.
	pub fn sign(
		&self,
		ctx: SignContext<Quorum>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		self.0.sign(ctx, msg)
	}
}

/// The ephemeral key holder: the per-boot ML-DSA-87 auth key.
pub struct EphemeralKeys(Holder<Ephemeral>);

impl EphemeralKeys {
	/// Derive the ephemeral auth key.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: EphemeralSeed) -> Result<Self, Error> {
		Holder::new(seed.as_bytes(), Label::EphemeralMlDsa87).map(Self)
	}

	/// The ephemeral auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<Ephemeral> {
		&self.0.public
	}

	/// Make a one-time encryption target for `ctx`, tied to `binding` (the
	/// approved manifest hash), signed by the auth key.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails while generating the key. If it fails while signing the target,
	/// AWS-LC aborts the process instead of returning.
	pub fn new_target(
		&self,
		ctx: EncryptContext,
		binding: &[u8; 32],
	) -> Result<(OneTimeKey, SignedTarget), Error> {
		let key = DecapsulationKey::generate()?;
		let (public, kid) = KemKeyId::public(&key);
		let signature = self.0.sign(
			ENCRYPTION_TARGET,
			&target_record(ctx.label(), &public, binding),
		)?;
		let aad = target_aad(binding, &self.0.public.id);
		let target = SignedTarget {
			context: ctx,
			key: public,
			kid,
			binding: *binding,
			signature,
		};
		Ok((OneTimeKey { key, kid, ctx, aad }, target))
	}
}

/// The operator key holder: the ML-DSA-87 operator auth key.
#[cfg(feature = "client")]
pub struct OperatorKeys(Holder<crate::role::Operator>);

#[cfg(feature = "client")]
impl OperatorKeys {
	/// Derive the operator auth key.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: crate::seed::OperatorSeed) -> Result<Self, Error> {
		Holder::new(seed.as_bytes(), Label::OperatorMlDsa87).map(Self)
	}

	/// The operator auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<crate::role::Operator> {
		&self.0.public
	}

	/// Sign `msg` for `ctx`.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if AWS-LC reports a signing failure. If the
	/// operating system random generator fails, AWS-LC aborts the process
	/// instead of returning.
	pub fn sign(
		&self,
		ctx: SignContext<crate::role::Operator>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		self.0.sign(ctx, msg)
	}
}

redacted_debug!(QuorumKeys, EphemeralKeys, OneTimeKey);
#[cfg(feature = "client")]
redacted_debug!(OperatorKeys);

/// A fresh ML-KEM-1024 decapsulation key for one envelope of one context.
/// It is never serialized, and decrypting consumes it.
pub struct OneTimeKey {
	key: DecapsulationKey,
	kid: KemKeyId,
	ctx: EncryptContext,
	aad: Vec<u8>,
}

impl OneTimeKey {
	/// Open the one envelope this key receives.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] if the envelope is for another key,
	/// context, binding or auth key, or was changed.
	pub fn decrypt(
		self,
		envelope: &Envelope,
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		envelope.open(&self.key, &self.kid, self.ctx, &self.aad)
	}
}

/// A one-time target record (type 10) and the auth key's signature record
/// over it, in a signed target record (type 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTarget {
	context: EncryptContext,
	key: CoseKey,
	kid: KemKeyId,
	binding: [u8; 32],
	signature: Signature,
}

fn target_value<'a>(
	label: &'a str,
	key: &'a CoseKey,
	binding: &'a [u8; 32],
) -> Value<'a> {
	Value::record(
		ObjectType::Target,
		[context::record(label), key.record(), Value::Bytes(binding)],
	)
}

fn target_record(label: &str, key: &CoseKey, binding: &[u8; 32]) -> Vec<u8> {
	target_value(label, key, binding).encode()
}

impl SignedTarget {
	/// Parse a signed target record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a record of
	/// another shape, [`Error::Target`] for a context that is not a QOS
	/// encryption context, a key that is not ML-KEM-1024 or a manifest hash
	/// that is not 32 bytes, [`Error::PublicKey`] for a key that is not a
	/// strict key record and [`Error::Signature`] for a malformed signature
	/// record.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [target, signature] = value.as_record(ObjectType::SignedTarget)?;
		let [context, key, binding] = target.as_record(ObjectType::Target)?;
		let [label] = context.as_record(ObjectType::Context)?;
		let Value::Text(label) = label else { return Err(Error::Target) };
		let key = CoseKey::from_value(key)?;
		Ok(Self {
			kid: KemKeyId::try_from(key.key_id()).map_err(|_| Error::Target)?,
			context: target_context(label).ok_or(Error::Target)?,
			key,
			binding: binding.as_byte_array().ok_or(Error::Target)?,
			signature: Signature::from_value(signature)?,
		})
	}

	/// The signed target record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		Value::record(
			ObjectType::SignedTarget,
			[
				target_value(self.context.label(), &self.key, &self.binding),
				self.signature.value(),
			],
		)
		.encode()
	}

	/// Check the target against the auth key that signed it, the context the
	/// sender intends and the binding it expects, and return the target key.
	///
	/// # Errors
	///
	/// Returns [`Error::Signature`] if `auth_key` did not sign the target and
	/// [`Error::Target`] if the target is for another context or binding.
	pub fn verify(
		&self,
		auth_key: &VerifyingKey<Ephemeral>,
		ctx: EncryptContext,
		binding: &[u8; 32],
	) -> Result<EncryptionKey, Error> {
		auth_key.verify(
			ENCRYPTION_TARGET,
			&target_record(self.context.label(), &self.key, &self.binding),
			&self.signature,
		)?;
		if self.context != ctx || self.binding != *binding {
			return Err(Error::Target);
		}
		Ok(EncryptionKey {
			key: self.key.clone(),
			kid: self.kid,
			ctx,
			aad: target_aad(binding, &auth_key.id()),
		})
	}
}

/// Run the sender checks on an enclave's one-time target and encrypt
/// `plaintext` to it for `ctx` with `aad = manifest_hash ‖ auth key id record`.
///
/// `attested_public_key` and `attested_user_data` are the `public_key` and
/// `user_data` of an attestation document the caller has already verified;
/// `auth_key` is the ephemeral auth key record received beside it. The
/// caller checks PCR16 against `qos_nsm`'s `SetupV2` manifest commitment of
/// the same `public_key`.
///
/// # Errors
///
/// Returns [`Error::UserData`] if `attested_user_data` is not
/// `manifest_hash`, the errors of [`EphemeralKeyIds::from_cbor`] for an
/// `attested_public_key` that is not an ephemeral key ids record,
/// [`Error::KeyId`] if `auth_key` does not hash to its auth key id, the errors of [`CoseKey::parse`] if `auth_key` is not a strict key
/// record, and the errors of [`SignedTarget::verify`].
pub fn encrypt_to_attested_target(
	attested_public_key: &[u8],
	attested_user_data: &[u8],
	auth_key: &[u8],
	target: &SignedTarget,
	ctx: EncryptContext,
	manifest_hash: &[u8; 32],
	plaintext: &[u8],
) -> Result<Envelope, Error> {
	if attested_user_data != manifest_hash {
		return Err(Error::UserData);
	}
	let ids = EphemeralKeyIds::from_cbor(attested_public_key)?;
	let auth_key = attested_ephemeral(ids.auth(), auth_key)?;
	target.verify(&auth_key, ctx, manifest_hash)?.encrypt(plaintext)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{
		context::{KEY_FORWARD, SHARE_POST},
		seed::EphemeralSeed,
	};

	#[test]
	fn an_envelope_sealed_for_another_context_or_aad_does_not_open() {
		let contents = format!("eph-seed-v1:{}", "07".repeat(32));
		let ephemeral = EphemeralKeys::from_seed(
			EphemeralSeed::from_file_contents(&contents).unwrap(),
		)
		.unwrap();
		let binding = [7; 32];
		let aad = target_aad(&binding, &ephemeral.auth_key().id());
		for (ctx, aad, opens) in [
			(SHARE_POST, aad.as_slice(), true),
			(KEY_FORWARD, aad.as_slice(), false),
			(SHARE_POST, &aad[..32], false),
		] {
			let (one_time, target) =
				ephemeral.new_target(SHARE_POST, &binding).unwrap();
			let envelope =
				Envelope::seal(&target.key, &target.kid, ctx, aad, b"share")
					.unwrap();
			assert_eq!(one_time.decrypt(&envelope).is_ok(), opens);
		}
	}
}
