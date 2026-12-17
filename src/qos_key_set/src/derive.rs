use crate::Error;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

const SALT: &[u8] = b"qos_key_set/v1";
const INFO: &[u8] = b"qos_key_set/v1/info";

pub(crate) const QUORUM_LABEL: &[u8] = b"qos_key_set/v1/quorum/ml-dsa-87";
pub(crate) const EPHEMERAL_LABEL: &[u8] = b"qos_key_set/v1/ephemeral/ml-dsa-87";
#[cfg(feature = "client")]
pub(crate) const OPERATOR_LABEL: &[u8] = b"qos_key_set/v1/operator/ml-dsa-87";

/// The label of an app key: `kind` is `ml-dsa-87` or `hpke`.
pub(crate) fn app_label(name: &str, kind: &str) -> Vec<u8> {
	format!("qos_key_set/v1/app/{name}/{kind}").into_bytes()
}

pub(crate) fn derive(
	seed: &[u8; 32],
	label: &[u8],
) -> Result<Box<Zeroizing<[u8; 32]>>, Error> {
	let len = u32::try_from(label.len()).map_err(|_| Error::Crypto)?;
	let mut signing_seed = Box::new(Zeroizing::new([0u8; 32]));
	Hkdf::<Sha512>::new(Some(SALT), seed)
		.expand_multi_info(
			&[INFO, &len.to_be_bytes(), label],
			signing_seed.as_mut_slice(),
		)
		.map_err(|_| Error::Crypto)?;
	Ok(signing_seed)
}
