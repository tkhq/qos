use crate::{
	Envelope, Error, Jwk, Signature, base64url,
	context::{EncryptContext, SignContext, encryption_target, target_context},
	derive::{Label, derive},
	hpke::DecapsulationKey,
	jwk::JwkJson,
	key_id::{
		EphemeralKeyId, KemKeyId, OperatorKeyId, QuorumKeyId, TypedKeyId,
	},
	ml_dsa::SigningKey,
	object::Object,
	role::{
		EncryptionRole, Ephemeral, Quorum, SigningRole, Target, TargetSigner,
	},
	seed::{EphemeralSeed, QuorumSeed},
};
use serde::Deserialize;
use std::fmt;
use zeroize::Zeroizing;

/// The public key of a signing role.
pub struct VerifyingKey<R: SigningRole> {
	jwk: Jwk,
	id: R::Id,
}

impl<R: SigningRole> VerifyingKey<R> {
	pub(crate) fn new(jwk: Jwk, id: R::Id) -> Self {
		Self { jwk, id }
	}

	/// The key id.
	#[must_use]
	pub fn id(&self) -> R::Id {
		self.id
	}

	/// The key as a JWK in QOS canonical JSON.
	#[must_use]
	pub fn to_jwk(&self) -> String {
		self.jwk.to_json()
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
		sig.verify(&self.jwk, self.id.key_id(), ctx.label(), msg)
	}
}

impl<R: SigningRole> Clone for VerifyingKey<R> {
	fn clone(&self) -> Self {
		Self::new(self.jwk.clone(), self.id)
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

/// The public key of an encryption role. It comes only from
/// [`SignedTarget::verify`].
pub struct EncryptionKey<R: EncryptionRole> {
	jwk: Jwk,
	kid: KemKeyId,
	ctx: EncryptContext<R>,
}

impl<R: EncryptionRole> EncryptionKey<R> {
	/// The key id.
	#[must_use]
	pub fn id(&self) -> KemKeyId {
		self.kid
	}

	/// Encrypt to this key for the context it was verified for, binding the
	/// caller's `aad`.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails or `plaintext` exceeds the AES-256-GCM limit.
	pub fn encrypt(
		&self,
		aad: &[u8],
		plaintext: &[u8],
	) -> Result<Envelope, Error> {
		Envelope::seal(&self.jwk, &self.kid, self.ctx.label(), aad, plaintext)
	}
}

impl<R: EncryptionRole> fmt::Debug for EncryptionKey<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("EncryptionKey").field(self.kid.key_id()).finish()
	}
}

fn pinned<R: SigningRole>(
	id: &R::Id,
	key: &[u8],
) -> Result<VerifyingKey<R>, Error> {
	Jwk::parse(key, id.key_id()).map(|jwk| VerifyingKey::new(jwk, *id))
}

/// The quorum public key, from its JWK and the id the caller already pins.
///
/// # Errors
///
/// Returns [`Error::PublicKey`] if the JWK does not parse strictly and
/// [`Error::KeyId`] if it does not hash to `pinned`.
pub fn quorum_key(
	pinned_id: &QuorumKeyId,
	key: &[u8],
) -> Result<VerifyingKey<Quorum>, Error> {
	pinned(pinned_id, key)
}

/// An operator auth key, from its JWK and the id a manifest holds.
///
/// # Errors
///
/// Returns [`Error::PublicKey`] if the JWK does not parse strictly and
/// [`Error::KeyId`] if it does not hash to `pinned`.
pub fn operator_key(
	pinned_id: &OperatorKeyId,
	key: &[u8],
) -> Result<VerifyingKey<crate::role::Operator>, Error> {
	pinned(pinned_id, key)
}

/// An ephemeral auth key, from its JWK and the id an attestation document
/// holds.
///
/// # Errors
///
/// Returns [`Error::PublicKey`] if the JWK does not parse strictly and
/// [`Error::KeyId`] if it does not hash to `pinned`.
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

impl<R: SigningRole> Holder<R> {
	fn new(seed: &[u8; 32], label: Label) -> Result<Self, Error> {
		let xi = derive(seed, label)?;
		let signing = SigningKey::from_xi(&xi)?;
		let jwk = signing.public_jwk();
		let id = R::Id::try_from(jwk.key_id())?;
		let public = VerifyingKey::new(jwk, id);
		Ok(Self { signing, public })
	}

	fn sign(
		&self,
		ctx: SignContext<R>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		Signature::sign(
			&self.signing,
			self.public.id.key_id(),
			ctx.label(),
			msg,
		)
	}
}

impl<R: TargetSigner> Holder<R> {
	fn new_target(
		&self,
		ctx: EncryptContext<Target>,
		binding: &[u8; 32],
	) -> Result<(OneTimeKey, SignedTarget), Error> {
		let key = DecapsulationKey::generate()?;
		let jwk = key.public_jwk();
		let (jwk_json, id) = jwk.to_json_with_id();
		let signature = self.sign(
			encryption_target(),
			target_record(ctx.label(), &jwk_json, binding).as_bytes(),
		)?;
		let kid = KemKeyId::try_from(id)?;
		let target = SignedTarget {
			context: ctx,
			jwk,
			kid,
			binding: *binding,
			signature,
		};
		Ok((OneTimeKey { key, kid, ctx }, target))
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
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails.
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
	/// fails.
	pub fn new_target(
		&self,
		ctx: EncryptContext<Target>,
		binding: &[u8; 32],
	) -> Result<(OneTimeKey, SignedTarget), Error> {
		self.0.new_target(ctx, binding)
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
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails.
	pub fn sign(
		&self,
		ctx: SignContext<crate::role::Operator>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		self.0.sign(ctx, msg)
	}

	/// Make a one-time encryption target for `ctx`, tied to `binding`,
	/// signed by the auth key.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails.
	pub fn new_target(
		&self,
		ctx: EncryptContext<Target>,
		binding: &[u8; 32],
	) -> Result<(OneTimeKey, SignedTarget), Error> {
		self.0.new_target(ctx, binding)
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
	ctx: EncryptContext<Target>,
}

impl OneTimeKey {
	/// Open the one envelope this key receives.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] if the envelope is for another key or
	/// context, or does not open with `aad`.
	pub fn decrypt(
		self,
		aad: &[u8],
		envelope: &Envelope,
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		envelope.open(&self.key, &self.kid, self.ctx.label(), aad)
	}
}

/// A one-time target record and the auth key's JWS over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTarget {
	context: EncryptContext<Target>,
	jwk: Jwk,
	kid: KemKeyId,
	binding: [u8; 32],
	signature: Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetJson {
	context: String,
	key: Object<JwkJson>,
	#[serde(with = "base64url")]
	manifest_hash: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedTargetJson {
	signature: String,
	target: Object<TargetJson>,
}

fn target_record(context: &str, jwk_json: &str, binding: &[u8; 32]) -> String {
	format!(
		r#"{{"context":"{context}","key":{jwk_json},"manifest_hash":"{}"}}"#,
		base64url::encode(binding),
	)
}

impl SignedTarget {
	/// Parse a signed target: a `qos_json` object with the members
	/// `signature` (the JWS) and `target` (the target record).
	///
	/// # Errors
	///
	/// Returns [`Error::Target`] for another member, a duplicate member, a
	/// context that is not a QOS encryption context, a key that is not
	/// ML-KEM-1024 or a manifest hash that is not 32 bytes,
	/// [`Error::PublicKey`] for a key that is not a strict JWK and
	/// [`Error::Signature`] for a signature that is not a detached JWS.
	pub fn from_json(json: &[u8]) -> Result<Self, Error> {
		let Object(parsed): Object<SignedTargetJson> =
			qos_json::from_slice(json).map_err(|_| Error::Target)?;
		let Object(target) = parsed.target;
		let jwk = Jwk::try_from(target.key.0)?;
		Ok(Self {
			kid: KemKeyId::try_from(jwk.key_id()).map_err(|_| Error::Target)?,
			context: target_context(&target.context).ok_or(Error::Target)?,
			jwk,
			binding: target
				.manifest_hash
				.try_into()
				.map_err(|_| Error::Target)?,
			signature: parsed.signature.parse()?,
		})
	}

	/// The signed target as QOS canonical JSON.
	#[must_use]
	pub fn to_json(&self) -> String {
		format!(
			r#"{{"signature":"{}","target":{}}}"#,
			self.signature,
			self.record(),
		)
	}

	/// Check the target against the auth key that signed it, the context the
	/// sender intends and the binding it expects, and return the target key.
	///
	/// # Errors
	///
	/// Returns [`Error::Signature`] if `auth_key` did not sign the target and
	/// [`Error::Target`] if the target is for another context or binding.
	pub fn verify<R: TargetSigner>(
		&self,
		auth_key: &VerifyingKey<R>,
		ctx: EncryptContext<Target>,
		binding: &[u8; 32],
	) -> Result<EncryptionKey<Target>, Error> {
		auth_key.verify(
			encryption_target(),
			self.record().as_bytes(),
			&self.signature,
		)?;
		if self.context != ctx || self.binding != *binding {
			return Err(Error::Target);
		}
		Ok(EncryptionKey { jwk: self.jwk.clone(), kid: self.kid, ctx })
	}

	fn record(&self) -> String {
		target_record(self.context.label(), &self.jwk.to_json(), &self.binding)
	}
}

/// Make the sender checks of an enclave's one-time target, in
/// order, and encrypt `plaintext` to it for `ctx` with
/// `aad = manifest_hash ‖ auth key id`.
///
/// `attested_public_key` and `attested_user_data` are the `public_key` and
/// `user_data` of an attestation document the caller has already verified;
/// `auth_key` is the ephemeral auth key JWK received beside it.
///
/// # Errors
///
/// Returns [`Error::KeyId`] if `attested_public_key` is not an ephemeral key
/// id or `auth_key` does not hash to it, [`Error::PublicKey`] if `auth_key`
/// is not a strict JWK, [`Error::UserData`] if `attested_user_data` is not
/// `manifest_hash`, and the errors of [`SignedTarget::verify`].
pub fn encrypt_to_attested_target(
	attested_public_key: &[u8],
	attested_user_data: &[u8],
	auth_key: &[u8],
	target: &SignedTarget,
	ctx: EncryptContext<Target>,
	manifest_hash: &[u8; 32],
	plaintext: &[u8],
) -> Result<Envelope, Error> {
	let id: EphemeralKeyId = std::str::from_utf8(attested_public_key)
		.map_err(|_| Error::KeyId)?
		.parse()?;
	let auth_key = attested_ephemeral(&id, auth_key)?;
	if attested_user_data != manifest_hash {
		return Err(Error::UserData);
	}
	let key = target.verify(&auth_key, ctx, manifest_hash)?;
	key.encrypt(&target_aad(manifest_hash, &id), plaintext)
}

/// The AAD of a one-time target that `auth_key_id` signs for
/// `manifest_hash`: `manifest_hash ‖ auth key id`.
#[must_use]
pub fn target_aad(
	manifest_hash: &[u8; 32],
	auth_key_id: &EphemeralKeyId,
) -> Vec<u8> {
	[manifest_hash.as_slice(), auth_key_id.to_string().as_bytes()].concat()
}
