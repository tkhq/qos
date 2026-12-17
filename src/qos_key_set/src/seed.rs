//! Typed seed files.

use crate::Error;
use std::{fs, path::Path};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn parse(
	contents: &str,
	prefix: &str,
	out: &mut [u8; 32],
) -> Result<(), Error> {
	let body = contents.strip_prefix(prefix).ok_or(Error::SeedFile)?;
	let hex = body.strip_suffix('\n').unwrap_or(body);
	if !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
		return Err(Error::SeedFile);
	}
	qos_hex::decode_to_buf(hex, out).map_err(|_| Error::SeedFile)
}

macro_rules! seed_type {
	(
		$(#[$doc:meta])* $name:ident,
		$(#[$parse_doc:meta])* parse = $parse:expr
	) => {
		$(#[$doc])*
		pub struct $name(Box<[u8; 32]>);

		impl Drop for $name {
			fn drop(&mut self) {
				self.0.as_mut().zeroize();
			}
		}

		impl ZeroizeOnDrop for $name {}

		impl $name {
			$(#[$parse_doc])*
			///
			/// # Errors
			///
			/// Returns an error if the contents do not match this seed format.
			pub fn from_file_contents(contents: &str) -> Result<Self, Error> {
				let mut seed = Self(Box::new([0u8; 32]));
				$parse(contents, &mut *seed.0)?;
				Ok(seed)
			}

			/// Read and parse a seed file.
			///
			/// # Errors
			///
			/// Returns an error if the file cannot be read or its contents
			/// are invalid for this seed type.
			pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
				let contents = Zeroizing::new(
					fs::read(path).map_err(|e| Error::SeedFileRead(e.kind()))?,
				);
				let contents =
					std::str::from_utf8(&contents).map_err(|_| Error::SeedFile)?;
				Self::from_file_contents(contents)
			}

			#[must_use]
			pub(crate) fn as_bytes(&self) -> &[u8; 32] {
				&self.0
			}
		}

		redacted_debug!($name);
	};
}

seed_type!(
	/// The quorum seed.
	QuorumSeed,
	/// Parse a quorum seed file compatible with `qos_p256`.
	parse = |contents: &str, out| qos_hex::decode_to_buf(contents.trim(), out)
		.map_err(|_| Error::SeedFile)
);
seed_type!(
	/// A per-boot ephemeral seed.
	EphemeralSeed,
	/// Parse an ephemeral seed file.
	parse = |contents, out| parse(contents, "eph-seed-v1:", out)
);
seed_type!(
	/// The seed of one app signing key, derived from the quorum seed.
	AppSigningSeed,
	/// Parse an app signing seed file.
	parse = |contents, out| parse(contents, APP_SIGNING_PREFIX, out)
);
seed_type!(
	/// The seed of one app decryption key, derived from the quorum seed.
	AppDecryptionSeed,
	/// Parse an app decryption seed file.
	parse = |contents, out| parse(contents, APP_DECRYPTION_PREFIX, out)
);

const APP_SIGNING_PREFIX: &str = "app-sign-seed-v1:";
const APP_DECRYPTION_PREFIX: &str = "app-enc-seed-v1:";

macro_rules! app_seed {
	($name:ident, $prefix:ident) => {
		impl $name {
			pub(crate) fn from_derived(bytes: &[u8; 32]) -> Self {
				let mut seed = Self(Box::new([0u8; 32]));
				seed.0.copy_from_slice(bytes);
				seed
			}

			/// The seed file contents that [`Self::from_file_contents`] parses.
			#[must_use]
			pub fn to_file_contents(&self) -> Zeroizing<String> {
				let hex = Zeroizing::new(qos_hex::encode(&self.0[..]));
				let mut contents = Zeroizing::new(String::with_capacity(
					$prefix.len().saturating_add(hex.len()).saturating_add(1),
				));
				contents.push_str($prefix);
				contents.push_str(&hex);
				contents.push('\n');
				contents
			}
		}
	};
}

app_seed!(AppSigningSeed, APP_SIGNING_PREFIX);
app_seed!(AppDecryptionSeed, APP_DECRYPTION_PREFIX);

#[cfg(feature = "client")]
seed_type!(
	/// An operator seed.
	OperatorSeed,
	/// Parse an operator seed file.
	parse = |contents, out| parse(contents, "op-seed-v1:", out)
);
