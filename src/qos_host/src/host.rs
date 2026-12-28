//! Enclave host implementation. The host primarily consists of a HTTP server
//! that proxies requests to the enclave by establishing a client connection
//! with the enclave.
//!
//! # IMPLEMENTERS NOTE
//!
//! The host HTTP server is currently implemented using the `axum` framework.
//! This may be swapped out in the future in favor of a lighter package in
//! order to slim the dependency tree. In the mean time, these resources can
//! help familiarize you with the abstractions:
//!
//! * Request body extractors: <https://github.com/tokio-rs/axum/blob/main/axum/src/docs/extract.md/>
//! * Response: <https://github.com/tokio-rs/axum/blob/main/axum/src/docs/response.md/>
//! * Responding with error: <https://github.com/tokio-rs/axum/blob/main/axum/src/docs/error_handling.md/>

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
	Json, Router,
	body::Bytes,
	extract::{DefaultBodyLimit, State},
	http::StatusCode,
	response::{Html, IntoResponse},
	routing::{get, post},
};
use qos_core::{
	client::{ClientError, SocketClient},
	io::SocketAddress,
	protocol::{
		ProtocolError, ProtocolPhase,
		msg::ProtocolMsg,
		services::boot::{Manifest, VersionedManifestEnvelope},
	},
	stats::EnclaveStats,
};
use qos_nsm::types::NsmResponse;

use crate::{
	ENCLAVE_HEALTH, ENCLAVE_INFO, ENCLAVE_STATS, EnclaveInfo,
	EnclaveVitalStats, Error, HOST_HEALTH, MAX_ENCODED_MSG_LEN, MESSAGE,
};

/// Resource shared across tasks in the `HostServer`.
#[derive(Debug)]
struct QosHostState {
	enclave_client: SocketClient,
}

/// HTTP server for the host of the enclave; proxies requests to the enclave.
#[allow(clippy::module_name_repetitions)]
pub struct HostServer {
	enclave_address: SocketAddress,
	timeout: Duration,
	addr: SocketAddr,
	base_path: Option<String>,
}

impl HostServer {
	/// Create a new `HostServer`. See `Self::serve` for starting the server.
	/// Uses `enclave_pool` to connect to the enclave for commands and `app_socket` to create
	/// a tcp to VSOCK bridge after the pivot is accepted if the `enable_host_bridge` is set to `true`.
	#[must_use]
	pub fn new(
		enclave_address: SocketAddress,
		timeout: Duration,
		addr: SocketAddr,
		base_path: Option<String>,
	) -> Self {
		Self { enclave_address, timeout, addr, base_path }
	}

	fn path(&self, endpoint: &str) -> String {
		if let Some(path) = self.base_path.as_ref() {
			format!("/{path}{endpoint}")
		} else {
			format!("/qos{endpoint}")
		}
	}

	/// Start the server, running indefinitely.
	///
	/// # Panics
	///
	/// Panics if there is an issue starting the server.
	// pub async fn serve(&self) -> Result<(), String> {
	pub async fn serve(self) {
		let enclave_client =
			SocketClient::single(self.enclave_address.clone(), self.timeout)
				.expect("unable to create enclave socket client");

		let state = Arc::new(QosHostState { enclave_client });

		let app = Router::new()
			.route(&self.path(HOST_HEALTH), get(Self::host_health))
			.route(&self.path(ENCLAVE_HEALTH), get(Self::enclave_health))
			.route(&self.path(MESSAGE), post(Self::message))
			.route(&self.path(ENCLAVE_INFO), get(Self::enclave_info))
			.route(&self.path(ENCLAVE_STATS), get(Self::enclave_stats))
			.layer(DefaultBodyLimit::disable())
			.with_state(state);

		println!("HostServer listening on {}", self.addr);

		let listener = tokio::net::TcpListener::bind(self.addr).await.unwrap();
		axum::serve(listener, app).await.unwrap();
	}

	/// Health route handler.
	#[allow(clippy::unused_async)]
	async fn host_health(_: State<Arc<QosHostState>>) -> impl IntoResponse {
		println!("Host health...");
		Html("Ok!")
	}

	/// Health route handler.
	async fn enclave_health(
		State(state): State<Arc<QosHostState>>,
	) -> impl IntoResponse {
		println!("Enclave health...");

		let encoded_request = ProtocolMsg::StatusRequest
			.to_json_wire()
			.expect("ProtocolMsg can always serialize. qed.");
		let encoded_response =
			match state.enclave_client.call(&encoded_request).await {
				Ok(encoded_response) => encoded_response,
				Err(e) => {
					let msg = format!(
						"Error while trying to send socket request to enclave: {e:?}"
					);
					eprintln!("{msg}");
					return (StatusCode::INTERNAL_SERVER_ERROR, Html(msg));
				}
			};

		let response = match ProtocolMsg::from_wire_any(&encoded_response) {
			Ok(r) => r,
			Err(e) => {
				let msg = format!(
					"Error deserializing response from enclave, make sure qos_host version match qos_core: {e}"
				);
				eprintln!("{msg}");
				return (StatusCode::INTERNAL_SERVER_ERROR, Html(msg));
			}
		};

		match response {
			ProtocolMsg::StatusResponse(phase) => {
				let inner = format!("{phase:?}");
				let status = match phase {
					ProtocolPhase::UnrecoverableError
					| ProtocolPhase::WaitingForBootInstruction
					| ProtocolPhase::WaitingForQuorumShards
					| ProtocolPhase::WaitingForForwardedKey => StatusCode::SERVICE_UNAVAILABLE,
					ProtocolPhase::QuorumKeyProvisioned
					| ProtocolPhase::GenesisBooted => StatusCode::OK,
				};

				(status, Html(inner))
			}
			other => {
				let msg = format!(
					"Unexpected response: Expected a ProtocolMsg::StatusResponse, but got: {other:?}"
				);
				eprintln!("{msg}");
				(StatusCode::INTERNAL_SERVER_ERROR, Html(msg))
			}
		}
	}

	async fn enclave_info(
		State(state): State<Arc<QosHostState>>,
	) -> Result<Json<EnclaveInfo>, Error> {
		println!("Enclave info...");

		let enc_status_req = ProtocolMsg::StatusRequest
			.to_json_wire()
			.expect("ProtocolMsg can always serialize. qed.");
		let enc_status_resp =
			state.enclave_client.call(&enc_status_req).await.map_err(|e| {
				Error(format!("error sending status request to enclave: {e:?}"))
			})?;

		let status_resp = match ProtocolMsg::from_wire_any(&enc_status_resp) {
			Ok(status_resp) => status_resp,
			Err(e) => {
				return Err(Error(format!(
					"error deserializing status response from enclave, make sure qos_host version match qos_core: {e:?}"
				)));
			}
		};
		let phase = match status_resp {
			ProtocolMsg::StatusResponse(phase) => phase,
			other => {
				return Err(Error(format!(
					"unexpected response: expected a ProtocolMsg::StatusResponse, but got: {other:?}"
				)));
			}
		};

		let manifest_envelope =
			get_manifest_envelope(&state.enclave_client).await.map_err(
				|e| Error(format!("unable to get manifest envelope: {e:?}")),
			)?;
		let ephemeral_key =
			get_eph_key_from_attestation_doc(&state.enclave_client).await;
		let vitals_log = if let Some(manifest) = manifest_envelope.as_ref() {
			serde_json::to_string(&EnclaveVitalStats {
				phase,
				namespace: manifest.namespace().name.clone(),
				nonce: manifest.namespace().nonce,
				pivot_hash: *manifest.pivot_hash(),
				pcr0: manifest.enclave().pcr0.clone(),
				pivot_args: manifest.args().to_vec(),
				ephemeral_key: ephemeral_key.clone(),
			})
			.expect("always valid json. qed.")
		} else {
			let info = serde_json::json!({
				"phase": phase,
				"ephemeralKey": ephemeral_key.clone(),
			});
			serde_json::to_string(&info).expect("always valid json. qed.")
		};

		println!("{vitals_log}");

		let info = EnclaveInfo { phase, manifest_envelope, ephemeral_key };

		Ok(Json(info))
	}

	/// Enclave stats route handler.
	///
	/// The values are not attested, see [`EnclaveStats`]. An enclave older than
	/// [`ProtocolMsg::StatsRequest`] answers with a protocol error, which is
	/// returned here as a 500.
	async fn enclave_stats(
		State(state): State<Arc<QosHostState>>,
	) -> Result<Json<EnclaveStats>, Error> {
		println!("Enclave stats...");

		let enc_stats_req = ProtocolMsg::StatsRequest
			.to_json_wire()
			.expect("ProtocolMsg can always serialize. qed.");
		let enc_stats_resp =
			state.enclave_client.call(&enc_stats_req).await.map_err(|e| {
				Error(format!("error sending stats request to enclave: {e:?}"))
			})?;

		let stats_resp = match ProtocolMsg::from_wire_any(&enc_stats_resp) {
			Ok(stats_resp) => stats_resp,
			Err(e) => {
				return Err(Error(format!(
					"error deserializing stats response from enclave, make sure qos_host version match qos_core: {e:?}"
				)));
			}
		};

		match stats_resp {
			ProtocolMsg::StatsResponse(enclave_stats) => {
				Ok(Json(enclave_stats))
			}
			other => Err(Error(format!(
				"unexpected response: expected a ProtocolMsg::StatsResponse, but got: {other:?}"
			))),
		}
	}

	/// Message route handler.
	async fn message(
		State(state): State<Arc<QosHostState>>,
		encoded_request: Bytes,
	) -> impl IntoResponse {
		if encoded_request.len() > MAX_ENCODED_MSG_LEN {
			return (
				StatusCode::BAD_REQUEST,
				ProtocolMsg::ProtocolErrorResponse(ProtocolError::OversizeMsg)
					.to_json_wire()
					.expect("ProtocolMsg can always serialize. qed."),
			);
		}

		match state.enclave_client.call(&encoded_request).await {
			Ok(encoded_response) => (StatusCode::OK, encoded_response),

			Err(e) => {
				eprintln!(
					"Error while trying to send request over socket to enclave: {e:?}"
				);

				(
					StatusCode::INTERNAL_SERVER_ERROR,
					ProtocolMsg::ProtocolErrorResponse(
						ProtocolError::EnclaveClient,
					)
					.to_json_wire()
					.expect("ProtocolMsg can always serialize. qed."),
				)
			}
		}
	}
}

async fn get_eph_key_from_attestation_doc(
	enclave_client: &SocketClient,
) -> Option<String> {
	use ProtocolMsg::LiveAttestationDocResponse;

	let req = ProtocolMsg::LiveAttestationDocRequest.to_json_wire().ok()?;
	let resp_bytes = enclave_client.call(&req).await.ok()?;
	let resp = ProtocolMsg::from_wire_any(&resp_bytes).ok()?;

	let LiveAttestationDocResponse { nsm_response, .. } = resp else {
		return None;
	};

	let NsmResponse::Attestation { document } = nsm_response else {
		return None;
	};

	let attestation_doc =
		qos_nsm::nitro::unsafe_attestation_doc_from_der(&document).ok()?;
	attestation_doc.public_key.as_ref().map(|pk| qos_hex::encode(pk))
}

// try to get the manifest denvelope from the enclave, used for restart handling of qos_host
async fn get_manifest_envelope(
	enclave_client: &SocketClient,
) -> Result<Option<VersionedManifestEnvelope>, ClientError> {
	let enc_manifest_envelope_req = ProtocolMsg::ManifestEnvelopeRequest
		.to_json_wire()
		.expect("ProtocolMsg can always serialize. qed.");
	let enc_manifest_envelope_resp =
		enclave_client.call(&enc_manifest_envelope_req).await?;

	let manifest_envelope_resp =
		ProtocolMsg::from_wire_any(&enc_manifest_envelope_resp)
			.map_err(|_| ClientError::ResponseMismatch)?;

	let manifest_envelope = match manifest_envelope_resp {
		ProtocolMsg::ManifestEnvelopeResponse { manifest_envelope } => {
			*manifest_envelope
		}
		_ => return Err(ClientError::ResponseMismatch),
	};

	Ok(manifest_envelope)
}
