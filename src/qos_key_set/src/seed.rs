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
	if hex.len() != 64
		|| !hex
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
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
			/// Returns [`Error::SeedFileRead`] if the file cannot be read and
			/// [`Error::SeedFile`] if its contents are not a seed file of
			/// this kind.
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
			pub fn as_bytes(&self) -> &[u8; 32] {
				&self.0
			}
		}

		redacted_debug!($name);
	};
}

seed_type!(
	/// The quorum seed. Its file is unchanged from `qos_p256`: 64 hex
	/// characters with no prefix.
	QuorumSeed,
	/// Parse quorum key file contents as `qos_p256` does: 64 hex characters
	/// of either case, with an optional `0x` prefix and surrounding
	/// whitespace.
	///
	/// # Errors
	///
	/// Returns [`Error::SeedFile`] for anything else.
	parse = |contents: &str, out| qos_hex::decode_to_buf(contents.trim(), out)
		.map_err(|_| Error::SeedFile)
);
seed_type!(
	/// A per-boot ephemeral seed, in a file prefixed `eph-seed-v1:`.
	EphemeralSeed,
	/// Parse seed file contents: the prefix `eph-seed-v1:`, 64 lowercase hex
	/// characters and at most one trailing newline.
	///
	/// # Errors
	///
	/// Returns [`Error::SeedFile`] for anything else.
	parse = |contents, out| parse(contents, "eph-seed-v1:", out)
);
#[cfg(feature = "client")]
seed_type!(
	/// An operator seed, in a file prefixed `op-seed-v1:`.
	OperatorSeed,
	/// Parse seed file contents: the prefix `op-seed-v1:`, 64 lowercase hex
	/// characters and at most one trailing newline.
	///
	/// # Errors
	///
	/// Returns [`Error::SeedFile`] for anything else.
	parse = |contents, out| parse(contents, "op-seed-v1:", out)
);
