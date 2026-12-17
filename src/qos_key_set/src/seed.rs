//! Typed seed files.

use crate::Error;
use std::{fs, path::Path};
use zeroize::{ZeroizeOnDrop, Zeroizing};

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
	qos_encoding::hex::decode_to_buf(hex, out).map_err(|_| Error::SeedFile)
}

macro_rules! seed_type {
	(
		$(#[$doc:meta])* $name:ident,
		$(#[$parse_doc:meta])* parse = $parse:expr
	) => {
		$(#[$doc])*
		#[derive(ZeroizeOnDrop)]
		pub struct $name([u8; 32]);

		impl $name {
			$(#[$parse_doc])*
			pub fn from_file_contents(contents: &str) -> Result<Self, Error> {
				let mut seed = Self([0u8; 32]);
				$parse(contents, &mut seed.0)?;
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

			/// The seed.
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
	///
	/// # Errors
	///
	/// Returns an error if the contents do not match this seed format.
	parse = |contents: &str, out| qos_encoding::hex::decode_to_buf(contents.trim(), out)
		.map_err(|_| Error::SeedFile)
);
seed_type!(
	/// A per-boot ephemeral seed.
	EphemeralSeed,
	/// Parse an ephemeral seed file.
	///
	/// # Errors
	///
	/// Returns an error if the contents do not match this seed format.
	parse = |contents, out| parse(contents, "eph-seed-v1:", out)
);
#[cfg(feature = "client")]
seed_type!(
	/// An operator seed.
	OperatorSeed,
	/// Parse an operator seed file.
	///
	/// # Errors
	///
	/// Returns an error if the contents do not match this seed format.
	parse = |contents, out| parse(contents, "op-seed-v1:", out)
);
