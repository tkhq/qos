/// Why a document could not be read or a proof could not be verified.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerificationError {
	/// A key, document, or payload could not be decoded.
	#[error("malformed input: {0}")]
	MalformedInput(&'static str),
	/// An external proof uses an unsupported scheme or lacks required evidence.
	#[error("unsupported proof: {0}")]
	UnsupportedProof(&'static str),
	/// The named Nitro authentication, time, or binding check failed.
	#[error("invalid attestation: {0}")]
	InvalidAttestation(&'static str),
	/// A required pin did not match the evidence.
	#[error("trust requirement not met: {0}")]
	TrustRequirementNotMet(&'static str),
	/// The required signer did not authenticate the supplied message.
	#[error("no matching signer")]
	NoMatchingSigner,
}

pub(super) fn invalid_attestation(error: &crate::Error) -> VerificationError {
	use crate::Error;
	use qos_nsm::nitro::AttestError as Nitro;

	VerificationError::InvalidAttestation(match error {
		Error::Document(Nitro::InvalidCOSESign1Signature) => "COSE signature",
		Error::Document(Nitro::InvalidCertChain(_) | Nitro::WebPki(_))
		| Error::Certificate(_) => "certificate chain",
		Error::Expired => "certificate expired",
		Error::NotYetValid => "certificate not yet valid",
		Error::Binding(
			Nitro::MissingUserData | Nitro::DifferentUserData { .. },
		) => "manifest hash",
		Error::Binding(Nitro::UnexpectedAttestationDocNonce) => "nonce",
		Error::Binding(Nitro::MissingPubKey) => "live key",
		Error::Binding(
			Nitro::MissingPcr { index: 17 }
			| Nitro::DifferentPcr { index: 17, .. },
		) => "PCR17",
		Error::Binding(Nitro::MissingPcr { index: 18 })
		| Error::ManifestOnlyCommitment(_) => "PCR18",
		Error::Binding(Nitro::MissingPcr { .. }) => "missing register",
		Error::Binding(Nitro::DifferentPcr { .. }) => "unused register",
		Error::Binding(_) => "PCR0–3 measurements",
		_ => "Nitro document",
	})
}
