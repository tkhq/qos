//! Seed derivation with HKDF-SHA512.

use crate::Error;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

const SALT: &[u8] = b"qos_key_set/v1";
const INFO: &[u8] = b"qos_key_set/v1/info";

/// Derive the signing seed for this role with HKDF-SHA512.
pub(crate) fn derive(
	seed: &[u8; 32],
	label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
	let len = u32::try_from(label.len()).map_err(|_| Error::Crypto)?;
	let mut signing_seed = Zeroizing::new([0u8; 32]);
	Hkdf::<Sha512>::new(Some(SALT), seed)
		.expand_multi_info(
			&[INFO, &len.to_be_bytes(), label],
			signing_seed.as_mut_slice(),
		)
		.map_err(|_| Error::Crypto)?;
	Ok(signing_seed)
}
