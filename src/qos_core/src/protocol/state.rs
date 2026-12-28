//! Quorum protocol state machine
use qos_nsm::NsmProvider;
use qos_p256::P256Pair;

use super::{
	error::ProtocolError, msg::ProtocolMsg, services::provision::SecretBuilder,
};
use crate::{handles::Handles, stats::SharedStats};

/// Enclave phase
#[derive(
	Debug,
	Copy,
	PartialEq,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
pub enum ProtocolPhase {
	// Keep legacy PascalCase wire values for backward compatibility with
	// existing clients, while accepting camelCase aliases during decode.
	/// The state machine cannot recover. The enclave must be rebooted.
	#[serde(rename = "UnrecoverableError", alias = "unrecoverableError")]
	UnrecoverableError,
	/// Waiting to receive a boot instruction.
	#[serde(
		rename = "WaitingForBootInstruction",
		alias = "waitingForBootInstruction"
	)]
	WaitingForBootInstruction,
	/// Genesis service has been booted. No further actions.
	#[serde(rename = "GenesisBooted", alias = "genesisBooted")]
	GenesisBooted,
	/// Waiting to receive K quorum shards
	#[serde(
		rename = "WaitingForQuorumShards",
		alias = "waitingForQuorumShards"
	)]
	WaitingForQuorumShards,
	/// The enclave has successfully provisioned its quorum key.
	#[serde(rename = "QuorumKeyProvisioned", alias = "quorumKeyProvisioned")]
	QuorumKeyProvisioned,
	/// Waiting for a forwarded key to be injected
	#[serde(
		rename = "WaitingForForwardedKey",
		alias = "waitingForForwardedKey"
	)]
	WaitingForForwardedKey,
}

/// Enclave routes
type ProtocolRouteResponse = Option<Result<ProtocolMsg, ProtocolMsg>>;
type ProtocolRouteHandler =
	dyn Fn(&ProtocolMsg, &mut ProtocolState) -> ProtocolRouteResponse;

struct ProtocolRoute {
	handler: Box<ProtocolRouteHandler>,
	ok_phase: ProtocolPhase, // the next phase if handler() == Ok
	err_phase: ProtocolPhase, // the next phase if handler() == Err
}

impl ProtocolRoute {
	pub fn try_msg(
		&self,
		msg: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		let resp = (self.handler)(msg, state);

		// ignore transitions in special cases
		if let Some(Ok(ProtocolMsg::ProvisionResponse { reconstructed })) = resp
			&& !reconstructed
		{
			return resp;
		}

		// handle state transitions
		let transition = match resp {
			None => None,
			Some(ref result) => match result {
				Ok(_) => Some(self.ok_phase),
				Err(_) => Some(self.err_phase),
			},
		};

		if let Some(phase) = transition
			&& let Err(e) = state.transition(phase)
		{
			return Some(Err(ProtocolMsg::ProtocolErrorResponse(e)));
		}

		resp
	}

	pub fn status(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::status),
			current_phase,
			current_phase,
		)
	}

	pub fn version(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::version),
			current_phase,
			current_phase,
		)
	}

	pub fn stats(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::stats),
			current_phase,
			current_phase,
		)
	}

	pub fn manifest_envelope(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::manifest_envelope),
			current_phase,
			current_phase,
		)
	}

	pub fn live_attestation_doc(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::live_attestation_doc),
			current_phase,
			current_phase,
		)
	}

	pub fn boot_genesis(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::boot_genesis),
			ProtocolPhase::GenesisBooted,
			ProtocolPhase::UnrecoverableError,
		)
	}

	pub fn boot_standard(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::boot_standard),
			ProtocolPhase::WaitingForQuorumShards,
			ProtocolPhase::UnrecoverableError,
		)
	}

	pub fn boot_key_forward(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::boot_key_forward),
			ProtocolPhase::WaitingForForwardedKey,
			ProtocolPhase::UnrecoverableError,
		)
	}

	pub fn provision(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::provision),
			ProtocolPhase::QuorumKeyProvisioned,
			ProtocolPhase::UnrecoverableError,
		)
	}

	pub fn export_key(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::export_key),
			current_phase,
			current_phase,
		)
	}

	pub fn inject_key(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::inject_key),
			ProtocolPhase::QuorumKeyProvisioned,
			ProtocolPhase::UnrecoverableError,
		)
	}

	fn new(
		handler: Box<ProtocolRouteHandler>,
		ok_phase: ProtocolPhase,
		err_phase: ProtocolPhase,
	) -> Self {
		ProtocolRoute { handler, ok_phase, err_phase }
	}
}

/// Enclave state
pub(crate) struct ProtocolState {
	pub provisioner: SecretBuilder,
	pub attestor: Box<dyn NsmProvider>,
	pub handles: Handles,
	pending_live_ephemeral_key: Option<P256Pair>,
	phase: ProtocolPhase,
	stats: SharedStats,
}

impl ProtocolState {
	pub fn new(
		attestor: Box<dyn NsmProvider>,
		handles: Handles,
		#[allow(unused)] test_only_init_phase_override: Option<ProtocolPhase>,
	) -> Self {
		let provisioner = SecretBuilder::new();

		#[cfg(any(feature = "mock", test))]
		let init_phase = if let Some(phase) = test_only_init_phase_override {
			phase
		} else {
			ProtocolPhase::WaitingForBootInstruction
		};
		#[cfg(not(any(feature = "mock", test)))]
		let init_phase = ProtocolPhase::WaitingForBootInstruction;

		Self {
			attestor,
			provisioner,
			pending_live_ephemeral_key: None,
			phase: init_phase,
			handles,
			stats: SharedStats::default(),
		}
	}

	pub fn with_stats(self, stats: SharedStats) -> Self {
		Self { stats, ..self }
	}

	pub fn get_phase(&self) -> ProtocolPhase {
		self.phase
	}

	pub(crate) fn set_pending_live_ephemeral_key(&mut self, key: P256Pair) {
		self.pending_live_ephemeral_key = Some(key);
	}

	pub(crate) fn take_pending_live_ephemeral_key(
		&mut self,
	) -> Result<P256Pair, ProtocolError> {
		self.pending_live_ephemeral_key
			.take()
			.ok_or(ProtocolError::MissingLiveEphemeralKey)
	}

	pub fn handle_msg_response(
		&mut self,
		msg_req: &ProtocolMsg,
	) -> ProtocolMsg {
		for route in &self.routes() {
			match route.try_msg(msg_req, self) {
				None => (),
				Some(result) => match result {
					Ok(msg_resp) | Err(msg_resp) => {
						return msg_resp;
					}
				},
			}
		}

		let err = ProtocolError::NoMatchingRoute(self.phase);
		ProtocolMsg::ProtocolErrorResponse(err)
	}

	#[allow(clippy::too_many_lines)]
	fn routes(&self) -> Vec<ProtocolRoute> {
		#[allow(clippy::match_same_arms)]
		match self.phase {
			ProtocolPhase::UnrecoverableError => {
				vec![
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::stats(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
				]
			}
			ProtocolPhase::GenesisBooted => {
				vec![
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::stats(self.phase),
				]
			}
			ProtocolPhase::WaitingForBootInstruction => vec![
				// baseline routes
				ProtocolRoute::status(self.phase),
				ProtocolRoute::version(self.phase),
				ProtocolRoute::stats(self.phase),
				ProtocolRoute::manifest_envelope(self.phase),
				// phase specific routes
				ProtocolRoute::boot_genesis(self.phase),
				ProtocolRoute::boot_standard(self.phase),
				ProtocolRoute::boot_key_forward(self.phase),
			],
			ProtocolPhase::WaitingForQuorumShards => {
				vec![
					// baseline routes
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::stats(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::provision(self.phase),
				]
			}
			ProtocolPhase::QuorumKeyProvisioned => {
				vec![
					// baseline routes
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::stats(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::export_key(self.phase),
				]
			}
			ProtocolPhase::WaitingForForwardedKey => {
				vec![
					// baseline routes
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::stats(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::inject_key(self.phase),
				]
			}
		}
	}

	pub fn transition(
		&mut self,
		next: ProtocolPhase,
	) -> Result<(), ProtocolError> {
		if self.phase == next {
			return Ok(());
		}

		#[allow(clippy::match_same_arms)]
		let transitions = match self.phase {
			ProtocolPhase::UnrecoverableError => vec![],
			ProtocolPhase::WaitingForBootInstruction => vec![
				ProtocolPhase::UnrecoverableError,
				ProtocolPhase::GenesisBooted,
				ProtocolPhase::WaitingForQuorumShards,
				ProtocolPhase::WaitingForForwardedKey,
			],
			ProtocolPhase::GenesisBooted => {
				vec![ProtocolPhase::UnrecoverableError]
			}
			ProtocolPhase::WaitingForQuorumShards => {
				vec![
					ProtocolPhase::UnrecoverableError,
					ProtocolPhase::QuorumKeyProvisioned,
				]
			}
			ProtocolPhase::QuorumKeyProvisioned => {
				vec![ProtocolPhase::UnrecoverableError]
			}
			ProtocolPhase::WaitingForForwardedKey => {
				vec![
					ProtocolPhase::UnrecoverableError,
					ProtocolPhase::QuorumKeyProvisioned,
				]
			}
		};

		if !transitions.contains(&next) {
			let prev = self.phase;
			self.phase = ProtocolPhase::UnrecoverableError;
			return Err(ProtocolError::InvalidStateTransition(prev, next));
		}

		self.phase = next;
		Ok(())
	}
}

mod handlers {
	use super::ProtocolRouteResponse;
	use crate::protocol::{
		ProtocolState,
		msg::ProtocolMsg,
		services::{
			attestation, boot, genesis, key, key::EncryptedQuorumKey, provision,
		},
	};

	// TODO: Add tests for this in the middle of some integration tests
	/// Status of the enclave.
	pub(super) fn status(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::StatusRequest = req {
			Some(Ok(ProtocolMsg::StatusResponse(state.get_phase())))
		} else {
			None
		}
	}

	/// QOS version and git commit of the running enclave. Captured at
	/// compile time — `CARGO_PKG_VERSION` for the version, and the
	/// `QOS_GIT_COMMIT` env var (set by `build.rs`) for the commit.
	pub(super) fn version(
		req: &ProtocolMsg,
		_state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::VersionRequest = req {
			Some(Ok(ProtocolMsg::VersionResponse {
				version: env!("CARGO_PKG_VERSION").to_string(),
				commit: env!("QOS_GIT_COMMIT").to_string(),
			}))
		} else {
			None
		}
	}

	/// Last sampled resource use and pivot restarts of the enclave.
	pub(super) fn stats(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::StatsRequest = req {
			Some(Ok(ProtocolMsg::StatsResponse(*state.stats.read().unwrap())))
		} else {
			None
		}
	}

	pub(super) fn manifest_envelope(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::ManifestEnvelopeRequest = req {
			Some(Ok(ProtocolMsg::ManifestEnvelopeResponse {
				manifest_envelope: Box::new(
					state.handles.get_manifest_envelope().ok(),
				),
			}))
		} else {
			None
		}
	}

	pub(super) fn provision(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::ProvisionRequest { share, approval } = req {
			let result = provision::provision(share, approval.clone(), state)
				.map(|reconstructed| ProtocolMsg::ProvisionResponse {
					reconstructed,
				})
				.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	/// Handle `ProtocolMsg::BootStandardRequest`.
	pub(super) fn boot_standard(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		let (manifest_envelope, pivot) = match req {
			ProtocolMsg::BootStandardRequest { manifest_envelope, pivot } => {
				((**manifest_envelope).clone(), pivot)
			}
			ProtocolMsg::BootStandardJsonEnvelopeRequest {
				manifest_envelope,
				pivot,
			} => (manifest_envelope.as_ref().clone().into_inner(), pivot),
			_ => return None,
		};

		let result = boot::boot_standard(state, manifest_envelope, pivot)
			.map(|nsm_response| ProtocolMsg::BootStandardResponse {
				nsm_response,
			})
			.map_err(ProtocolMsg::ProtocolErrorResponse);

		Some(result)
	}

	pub(super) fn boot_genesis(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::BootGenesisRequest { set, dr_key } = req {
			let result = genesis::boot_genesis(state, set, dr_key.clone())
				.map(|(genesis_output, nsm_response)| {
					ProtocolMsg::BootGenesisResponse {
						nsm_response,
						genesis_output: Box::new(genesis_output),
					}
				})
				.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	pub(super) fn live_attestation_doc(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::LiveAttestationDocRequest = req {
			let result = attestation::live_attestation_doc(state)
				.map(|nsm_response| ProtocolMsg::LiveAttestationDocResponse {
					nsm_response,
					manifest_envelope: state
						.handles
						.get_manifest_envelope()
						.ok()
						.map(Box::new),
				})
				.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	pub(super) fn boot_key_forward(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::BootKeyForwardRequest { manifest_envelope, pivot } =
			req
		{
			let result = key::boot_key_forward(state, manifest_envelope, pivot)
				.map(|nsm_response| ProtocolMsg::BootKeyForwardResponse {
					nsm_response,
				})
				.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	pub(super) fn export_key(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::ExportKeyRequest {
			manifest_envelope,
			cose_sign1_attestation_doc,
		} = req
		{
			let result = key::export_key(
				state,
				manifest_envelope,
				cose_sign1_attestation_doc,
			)
			.map(|key| {
				let EncryptedQuorumKey { encrypted_quorum_key, signature } =
					key;
				ProtocolMsg::ExportKeyResponse {
					encrypted_quorum_key,
					signature,
				}
			})
			.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	pub(super) fn inject_key(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::InjectKeyRequest {
			encrypted_quorum_key,
			signature,
		} = req
		{
			let result = key::inject_key(
				state,
				EncryptedQuorumKey {
					encrypted_quorum_key: encrypted_quorum_key.clone(),
					signature: signature.clone(),
				},
			)
			.map(|()| ProtocolMsg::InjectKeyResponse)
			.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}
}

#[cfg(test)]
mod tests {
	use qos_nsm::mock::MockNsm;

	use super::*;
	use crate::stats::{EnclaveStats, ResourceUsage};

	#[test]
	fn stats_request_is_answered_in_every_phase() {
		let expected = EnclaveStats {
			resources: Some(ResourceUsage {
				uptime_ms: 20_050,
				cpu_time_ms: 16_100,
				memory_total_bytes: 2_097_152_000,
				memory_available_bytes: 1_048_576_000,
			}),
			pivot_restarts: 3,
		};

		for phase in [
			ProtocolPhase::UnrecoverableError,
			ProtocolPhase::WaitingForBootInstruction,
			ProtocolPhase::GenesisBooted,
			ProtocolPhase::WaitingForQuorumShards,
			ProtocolPhase::QuorumKeyProvisioned,
			ProtocolPhase::WaitingForForwardedKey,
		] {
			let shared = SharedStats::default();
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				Handles::new(
					"stats.eph".to_string(),
					"stats.quorum".to_string(),
					"stats.manifest".to_string(),
					"stats.pivot".to_string(),
				),
				Some(phase),
			)
			.with_stats(shared.clone());

			// A sample taken after the server started must be visible.
			*shared.write().unwrap() = expected;

			assert_eq!(
				state.handle_msg_response(&ProtocolMsg::StatsRequest),
				ProtocolMsg::StatsResponse(expected),
				"{phase:?}"
			);
			assert_eq!(state.get_phase(), phase);
		}
	}
}
