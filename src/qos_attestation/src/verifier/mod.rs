//! Verify a payload or an enclave against an app's trust policy.
//!
//! Start with [`TrustedApp::verifier`]. [`DirectQuorumKey`] checks a payload
//! with `verify()`. [`ExactManifest`] and [`EndorsedBoot`] check a boot and
//! optional live-key payload with `verify(at)`. Certificates must be valid
//! at the signed boot time, which cannot exceed `at`.
//!
//! The app type identifies the policy. If its pins vary at runtime, inspect
//! the returned key or manifest hash to identify the particular signer.
//! A signature authenticates a message, without establishing when it was
//! signed, whether it was replayed, or whether its contents are true.

mod documents;
mod enclave;
mod error;
mod keys;
mod policy;
mod proof;

#[cfg(test)]
mod tests;

pub use documents::{
	Attestation, ExactBytes, Manifest, PayloadWithSignature,
	QuorumKeyEndorsement, Sha256Input,
};
pub use enclave::VerifiedEnclave;
pub use error::VerificationError;
pub use keys::{ManifestHash, PublicKey, Signature};
pub use policy::{
	ChainBuilder, DirectQuorumKey, EndorsedBoot, EndorsesOwnAttestations,
	ExactManifest, HasManifestHash, HasQuorumKey, PolicyBuilder, TrustChain,
	TrustPolicy, TrustedApp,
};
pub use proof::{
	AwaitingEndorsement, AwaitingManifest, EnclavePayload, EnclaveProof,
	QuorumPayload, SignedByEnclaveKey, SignedByQuorumKey, Verifier,
};

// Exercise the public API from outside the crate. Keep each invalid
// expression separate so one error cannot hide another.
#[cfg(doctest)]
mod invalid_chains {
	//! ```compile_fail,E0277
	//! use qos_attestation::verifier::*;
	//! struct Other;
	//! impl TrustChain for Other {}
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn no_selection<A: HasManifestHash>(app: &A) {
	//!     TrustPolicy::builder(app).build();
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn two_selections<A: HasManifestHash>(app: &A) {
	//!     TrustPolicy::builder(app).exact_manifest().exact_manifest();
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn wrong_signer_policy<A: EndorsesOwnAttestations>(
	//!     app: &A,
	//! ) -> TrustPolicy<A, EndorsedBoot> {
	//!     TrustPolicy::builder(app).quorum_key().build()
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn direct_test_root<A>(builder: PolicyBuilder<A, DirectQuorumKey>) {
	//!     builder.with_test_nitro_root(b"root");
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn direct_attestation<A>(v: Verifier<A, DirectQuorumKey>, a: &Attestation) {
	//!     v.with_attestation(a);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! use std::time::SystemTime;
	//! fn no_documents<A>(v: Verifier<A, ExactManifest>, at: SystemTime) {
	//!     v.verify(at);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn manifest_first<A>(v: Verifier<A, ExactManifest>, m: &Manifest) {
	//!     v.with_manifest(m);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! use std::time::SystemTime;
	//! fn missing_manifest<A>(
	//!     v: Verifier<A, ExactManifest>,
	//!     a: &Attestation,
	//!     at: SystemTime,
	//! ) {
	//!     v.with_attestation(a).verify(at);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn duplicate_attestation<A>(v: Verifier<A, ExactManifest>, a: &Attestation) {
	//!     v.with_attestation(a).with_attestation(a);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn duplicate_manifest<A>(v: AwaitingManifest<A, ExactManifest>, m: &Manifest) {
	//!     v.with_manifest(m).with_manifest(m);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn exact_endorsement<A>(
	//!     v: AwaitingManifest<A, ExactManifest>,
	//!     m: &Manifest,
	//!     e: &QuorumKeyEndorsement,
	//! ) {
	//!     v.with_manifest(m).with_quorum_key_endorsement(e);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn duplicate_endorsement<A>(v: AwaitingEndorsement<A>, e: &QuorumKeyEndorsement) {
	//!     v.with_quorum_key_endorsement(e).with_quorum_key_endorsement(e);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! use std::time::SystemTime;
	//! fn missing_endorsement<A>(v: AwaitingEndorsement<A>, at: SystemTime) {
	//!     v.verify(at);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn payload_without_endorsement<A>(
	//!     v: AwaitingEndorsement<A>,
	//!     p: &PayloadWithSignature<ExactBytes>,
	//! ) {
	//!     v.with_payload(p);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn bare_endorser<A>(
	//!     v: Verifier<A, EndorsedBoot>,
	//!     p: &PayloadWithSignature<ExactBytes>,
	//! ) {
	//!     v.with_payload(p);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0599
	//! use qos_attestation::verifier::*;
	//! fn duplicate_payload<A>(
	//!     v: EnclaveProof<A>,
	//!     p: &PayloadWithSignature<ExactBytes>,
	//! ) {
	//!     v.with_payload(p).with_payload(p);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0061
	//! use qos_attestation::verifier::*;
	//! use std::time::SystemTime;
	//! fn direct_with_time<A, T>(v: QuorumPayload<A, T>, at: SystemTime) {
	//!     v.verify(at);
	//! }
	//! ```
	//!
	//! ```compile_fail,E0061
	//! use qos_attestation::verifier::*;
	//! fn boot_without_time<A>(v: EnclaveProof<A>) {
	//!     v.verify();
	//! }
	//! ```
	//!
	//! ```compile_fail,E0061
	//! use qos_attestation::verifier::*;
	//! fn payload_without_time<A, T>(v: EnclavePayload<A, T>) {
	//!     v.verify();
	//! }
	//! ```
	//!
	//! ```compile_fail,E0308
	//! use qos_attestation::verifier::*;
	//! fn direct_as_enclave<A, T>(v: QuorumPayload<A, T>) {
	//!     let _: SignedByEnclaveKey<A, T> = v.verify().unwrap();
	//! }
	//! ```
	//!
	//! ```compile_fail,E0308
	//! use qos_attestation::verifier::*;
	//! use std::time::SystemTime;
	//! fn enclave_as_direct<A, T>(v: EnclavePayload<A, T>, at: SystemTime) {
	//!     let _: SignedByQuorumKey<A, T> = v.verify(at).unwrap();
	//! }
	//! ```
}
