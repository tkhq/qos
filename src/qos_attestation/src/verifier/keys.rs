use qos_p256::P256Public;

use super::VerificationError::{self, MalformedInput};

// Use the same hex grammar for constants and runtime pins.
const fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
	let bytes = s.as_bytes();
	if bytes.len() != 2 * N {
		return None;
	}
	let mut out = [0; N];
	let mut i = 0;
	while i < bytes.len() {
		let digit = match bytes[i] {
			c @ b'0'..=b'9' => c - b'0',
			c @ b'a'..=b'f' => c - b'a' + 10,
			c @ b'A'..=b'F' => c - b'A' + 10,
			_ => return None,
		};
		out[i / 2] = (out[i / 2] << 4) | digit;
		i += 1;
	}
	Some(out)
}

/// A public key with its signature scheme. Equality includes the encryption
/// component of a QOS composite key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(Key);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Key {
	QosP256([u8; 130]),
}

impl PublicKey {
	/// Pin a published composite P-256 key. Both points are validated at use.
	///
	/// # Panics
	/// Panics on malformed hex or incorrect length.
	#[must_use]
	pub const fn from_qos_p256_hex_const(hex_key: &str) -> Self {
		Self(Key::QosP256(hex(hex_key).expect("invalid QOS P-256 hex")))
	}

	/// Read a hex-encoded QOS composite P-256 key.
	///
	/// # Errors
	/// Fails on invalid hex, length, or curve points.
	pub fn from_qos_p256_hex(hex_key: &str) -> Result<Self, VerificationError> {
		Self::from_qos_p256_bytes(
			&hex::<130>(hex_key).ok_or(MalformedInput("QOS P-256 hex"))?,
		)
	}

	/// Read the uncompressed encryption point followed by the signing point.
	///
	/// # Errors
	/// Fails on invalid length or curve points.
	pub fn from_qos_p256_bytes(
		bytes: &[u8],
	) -> Result<Self, VerificationError> {
		let key = Self(Key::QosP256(
			bytes
				.try_into()
				.map_err(|_| MalformedInput("QOS P-256 key length"))?,
		));
		key.p256()?;
		Ok(key)
	}

	fn p256(&self) -> Result<P256Public, VerificationError> {
		let Key::QosP256(bytes) = &self.0;
		P256Public::from_bytes(bytes)
			.map_err(|_| MalformedInput("QOS P-256 public key"))
	}

	pub(super) fn verifies(
		&self,
		message: &[u8],
		signature: &Signature,
	) -> bool {
		match (&self.0, &signature.0) {
			(Key::QosP256(_), RawSignature::P256(bytes)) => {
				self.p256().is_ok_and(|key| key.verify(message, bytes).is_ok())
			}
		}
	}
}

/// An unverified signature with its scheme.
#[derive(Clone, Debug)]
pub struct Signature(RawSignature);

#[derive(Clone, Debug)]
enum RawSignature {
	P256([u8; 64]),
}

impl Signature {
	/// Decode a hex-encoded raw P-256 signature.
	///
	/// # Errors
	/// Fails on malformed hex or incorrect length.
	pub fn from_p256_hex(signature: &str) -> Result<Self, VerificationError> {
		Ok(Self(RawSignature::P256(
			hex(signature).ok_or(MalformedInput("P-256 signature hex"))?,
		)))
	}

	/// Read a raw P-256 ECDSA signature (`r || s`). Verification uses SHA-256.
	///
	/// # Errors
	/// Fails on incorrect length.
	pub fn from_p256_bytes(bytes: &[u8]) -> Result<Self, VerificationError> {
		Ok(Self(RawSignature::P256(
			bytes
				.try_into()
				.map_err(|_| MalformedInput("P-256 signature length"))?,
		)))
	}
}

/// The SHA-256 hash of a QOS manifest. Pin only code that commits the
/// manifest and live key to PCR17 and the manifest to PCR18, then locks all
/// 32 registers prior to app startup. The code must release the live key only
/// upon provisioning. The verifier cannot check these properties of the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestHash(pub(super) [u8; 32]);

impl ManifestHash {
	/// Pin a published manifest hash.
	///
	/// # Panics
	/// Panics on malformed hex or incorrect length.
	#[must_use]
	pub const fn from_hex_const(hash: &str) -> Self {
		Self(hex(hash).expect("invalid manifest hash"))
	}

	/// Read a hex-encoded manifest hash.
	///
	/// # Errors
	/// Fails on malformed hex or incorrect length.
	pub fn from_hex(hash: &str) -> Result<Self, VerificationError> {
		hex(hash).map(Self).ok_or(MalformedInput("manifest hash"))
	}
}
