//! Quorum protocol state machine
use super::{
	error::ProtocolError,
	msg::ProtocolMsg,
	services::{
		app_keys::AppPublicKey,
		boot::{LiveKeys, SetupKeys},
		key::KeyForwardTarget,
		provision::{SecretBuilder, ShareTargets},
	},
};
use crate::handles::Handles;
use qos_nsm::NsmProvider;
use qos_p256::P256Pair;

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

	pub fn manifest_envelope(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::manifest_envelope),
			current_phase,
			current_phase,
		)
	}

	pub fn app_keys(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::app_keys),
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

	pub fn retry_boot_key_forward(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::retry_boot_key_forward),
			current_phase,
			current_phase,
		)
	}

	pub fn boot_key_forward(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::boot_key_forward),
			ProtocolPhase::WaitingForForwardedKey,
			ProtocolPhase::UnrecoverableError,
		)
	}

	pub fn share_target(current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::share_target),
			current_phase,
			current_phase,
		)
	}

	pub fn share_post(_current_phase: ProtocolPhase) -> Self {
		ProtocolRoute::new(
			Box::new(handlers::share_post),
			ProtocolPhase::QuorumKeyProvisioned,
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
	pub(crate) setup_keys: Option<SetupKeys>,
	pub share_targets: Option<ShareTargets>,
	pub key_forward_target: Option<KeyForwardTarget>,
	pending_live_ephemeral_keys: Option<LiveKeys>,
	/// The quorum key when the manifest declares app keys, so it stays out of
	/// the pivot's file system.
	pub(crate) quorum_key: Option<P256Pair>,
	/// The public keys of the app keys the manifest declares.
	pub(crate) app_public_keys: Option<Vec<AppPublicKey>>,
	/// Whether a manifest may ask for a client bridge: the enclave has egress
	/// support and its control socket is VSOCK.
	pub client_bridges: bool,
	phase: ProtocolPhase,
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
			setup_keys: None,
			share_targets: None,
			key_forward_target: None,
			pending_live_ephemeral_keys: None,
			quorum_key: None,
			app_public_keys: None,
			client_bridges: cfg!(feature = "egress"),
			phase: init_phase,
			handles,
		}
	}

	/// The quorum key, from memory when the manifest declares app keys and
	/// otherwise from its file.
	pub(crate) fn quorum_key(&self) -> Result<P256Pair, ProtocolError> {
		match &self.quorum_key {
			Some(pair) => {
				Ok(P256Pair::from_master_seed(pair.to_master_seed())?)
			}
			None => self.handles.get_quorum_key(),
		}
	}

	pub fn get_phase(&self) -> ProtocolPhase {
		self.phase
	}

	fn drop_expired_targets(&mut self) -> Result<(), ProtocolError> {
		if self.share_targets.is_none() && self.key_forward_target.is_none() {
			return Ok(());
		}
		let now_ms = self.attestor.timestamp_ms()?;
		if let Some(targets) = &mut self.share_targets {
			targets.drop_expired(now_ms);
		}
		self.key_forward_target.take_if(|target| !target.usable_at(now_ms));
		Ok(())
	}

	pub(crate) fn setup_p256(
		&self,
	) -> Result<&qos_p256::P256Pair, ProtocolError> {
		self.setup_keys
			.as_ref()
			.and_then(SetupKeys::p256)
			.ok_or(ProtocolError::MissingEphemeralKey)
	}

	pub(crate) fn set_pending_live_ephemeral_keys(&mut self, keys: LiveKeys) {
		self.pending_live_ephemeral_keys = Some(keys);
	}

	#[cfg(test)]
	pub(crate) fn set_pending_live_ephemeral_key(
		&mut self,
		key: qos_p256::P256Pair,
	) {
		self.set_pending_live_ephemeral_keys(LiveKeys {
			p256: key,
			auth: None,
		});
	}

	pub(crate) fn take_pending_live_ephemeral_keys(
		&mut self,
	) -> Result<LiveKeys, ProtocolError> {
		self.pending_live_ephemeral_keys
			.take()
			.ok_or(ProtocolError::MissingLiveEphemeralKey)
	}

	pub fn handle_msg_response(
		&mut self,
		msg_req: &ProtocolMsg,
	) -> ProtocolMsg {
		if let Err(e) = self.drop_expired_targets() {
			return ProtocolMsg::ProtocolErrorResponse(e);
		}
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
					ProtocolRoute::manifest_envelope(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
				]
			}
			ProtocolPhase::GenesisBooted => {
				vec![
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
				]
			}
			ProtocolPhase::WaitingForBootInstruction => vec![
				// baseline routes
				ProtocolRoute::status(self.phase),
				ProtocolRoute::version(self.phase),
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
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::provision(self.phase),
					ProtocolRoute::share_target(self.phase),
					ProtocolRoute::share_post(self.phase),
				]
			}
			ProtocolPhase::QuorumKeyProvisioned => {
				vec![
					// baseline routes
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::export_key(self.phase),
					ProtocolRoute::app_keys(self.phase),
				]
			}
			ProtocolPhase::WaitingForForwardedKey => {
				vec![
					// baseline routes
					ProtocolRoute::status(self.phase),
					ProtocolRoute::version(self.phase),
					ProtocolRoute::live_attestation_doc(self.phase),
					ProtocolRoute::manifest_envelope(self.phase),
					// phase specific routes
					ProtocolRoute::inject_key(self.phase),
					ProtocolRoute::retry_boot_key_forward(self.phase),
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

		let result = if transitions.contains(&next) {
			self.phase = next;
			Ok(())
		} else {
			let prev = self.phase;
			self.phase = ProtocolPhase::UnrecoverableError;
			Err(ProtocolError::InvalidStateTransition(prev, next))
		};
		if matches!(
			self.phase,
			ProtocolPhase::UnrecoverableError
				| ProtocolPhase::QuorumKeyProvisioned
		) {
			self.setup_keys = None;
			self.pending_live_ephemeral_keys = None;
			self.share_targets = None;
			self.key_forward_target = None;
		}
		result
	}
}

mod handlers {
	use super::ProtocolRouteResponse;
	use crate::protocol::{
		ProtocolError, ProtocolState,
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

	pub(super) fn share_target(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::ShareTargetRequest { member } = req {
			let result = provision::share_target(member, state)
				.map(|(nsm_response, ephemeral_auth_key, target)| {
					ProtocolMsg::ShareTargetResponse {
						nsm_response,
						ephemeral_auth_key,
						target,
					}
				})
				.map_err(ProtocolMsg::ProtocolErrorResponse);

			Some(result)
		} else {
			None
		}
	}

	pub(super) fn share_post(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		match req {
			ProtocolMsg::SharePostRequest { .. } => {
				Some(Err(ProtocolMsg::ProtocolErrorResponse(
					ProtocolError::ShareHolderUnauthenticated,
				)))
			}
			ProtocolMsg::SharePostAuthRequest {
				member,
				envelope,
				member_key,
				signature,
			} => {
				let post =
					provision::SharePost { envelope, member_key, signature };
				let result = provision::post_share(member, &post, state)
					.map(|reconstructed| ProtocolMsg::ProvisionResponse {
						reconstructed,
					})
					.map_err(ProtocolMsg::ProtocolErrorResponse);

				Some(result)
			}
			_ => None,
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
			.map(
				|(nsm_response, ephemeral_auth_key)| match ephemeral_auth_key {
					Some(ephemeral_auth_key) => {
						ProtocolMsg::BootStandardAuthResponse {
							nsm_response,
							ephemeral_auth_key,
						}
					}
					None => ProtocolMsg::BootStandardResponse { nsm_response },
				},
			)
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

	pub(super) fn app_keys(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::AppKeysRequest = req {
			let result = attestation::app_keys_attestation_doc(state)
				.map(|(nsm_response, app_keys)| ProtocolMsg::AppKeysResponse {
					nsm_response,
					app_keys,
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
			let result = attestation::current_attestation_doc(state)
				.map(|(nsm_response, ephemeral_auth_key, manifest_envelope)| {
					let manifest_envelope = Some(Box::new(manifest_envelope));
					match ephemeral_auth_key {
						Some(ephemeral_auth_key) => {
							ProtocolMsg::LiveAttestationDocAuthResponse {
								nsm_response,
								ephemeral_auth_key,
								manifest_envelope,
							}
						}
						None => ProtocolMsg::LiveAttestationDocResponse {
							nsm_response,
							manifest_envelope,
						},
					}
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
			Some(boot_key_forward_response(key::boot_key_forward(
				state,
				manifest_envelope,
				pivot,
			)))
		} else {
			None
		}
	}

	pub(super) fn retry_boot_key_forward(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		if let ProtocolMsg::BootKeyForwardRequest {
			manifest_envelope, ..
		} = req
		{
			Some(boot_key_forward_response(key::retry_boot_key_forward(
				state,
				manifest_envelope,
			)))
		} else {
			None
		}
	}

	fn boot_key_forward_response(
		result: Result<key::BootKeyForward, ProtocolError>,
	) -> Result<ProtocolMsg, ProtocolMsg> {
		result
			.map(
				|(nsm_response, auth_key_and_target)| match auth_key_and_target
				{
					Some((ephemeral_auth_key, target)) => {
						ProtocolMsg::BootKeyForwardAuthResponse {
							nsm_response,
							ephemeral_auth_key,
							target,
						}
					}
					None => {
						ProtocolMsg::BootKeyForwardResponse { nsm_response }
					}
				},
			)
			.map_err(ProtocolMsg::ProtocolErrorResponse)
	}

	pub(super) fn export_key(
		req: &ProtocolMsg,
		state: &mut ProtocolState,
	) -> ProtocolRouteResponse {
		let (
			manifest_envelope,
			cose_sign1_attestation_doc,
			auth_key_and_target,
		) = match req {
			ProtocolMsg::ExportKeyRequest {
				manifest_envelope,
				cose_sign1_attestation_doc,
			} => (manifest_envelope, cose_sign1_attestation_doc, None),
			ProtocolMsg::ExportKeyToTargetRequest {
				manifest_envelope,
				cose_sign1_attestation_doc,
				ephemeral_auth_key,
				target,
			} => (
				manifest_envelope,
				cose_sign1_attestation_doc,
				Some((ephemeral_auth_key.as_str(), target.as_str())),
			),
			_ => return None,
		};
		let result = key::export_key(
			state,
			manifest_envelope,
			cose_sign1_attestation_doc,
			auth_key_and_target,
		)
		.map(|key| {
			let EncryptedQuorumKey { encrypted_quorum_key, signature } = key;
			ProtocolMsg::ExportKeyResponse { encrypted_quorum_key, signature }
		})
		.map_err(ProtocolMsg::ProtocolErrorResponse);

		Some(result)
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
