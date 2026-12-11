//! The reaper shuts down, rather than aborting, when it cannot start the
//! pivot or its bridges after boot.

use std::time::Duration;

use integration::PIVOT_LOOP_PATH;
use qos_core::{
	handles::Handles,
	io::{IOError, SocketAddress},
	protocol::services::boot::{BridgeConfig, ManifestEnvelope},
	reaper::{PivotError, Reaper},
};
use qos_nsm::mock::MockNsm;
use qos_test_primitives::PathWrapper;

const EXECUTE_TIMEOUT: Duration = Duration::from_secs(30);

/// Run the reaper in `dir` with `manifest_envelope`, a quorum key and the
/// pivot at `pivot_path` in place, after `prepare` runs on the fresh
/// `dir`, wait for it to return, and run `after` on `dir` before it is
/// removed.
async fn execute_booted(
	dir: &str,
	pivot_path: String,
	manifest_envelope: &ManifestEnvelope,
	prepare: impl FnOnce(&str),
	after: impl FnOnce(&str),
) -> Result<(), PivotError> {
	drop(std::fs::remove_dir_all(dir));
	std::fs::create_dir_all(dir).unwrap();
	prepare(dir);
	let _dir = PathWrapper::from(dir);
	let handles = Handles::new(
		format!("{dir}/ephemeral.key"),
		format!("{dir}/quorum.key"),
		format!("{dir}/manifest"),
		pivot_path,
	);
	handles.put_manifest_envelope(manifest_envelope).unwrap();
	std::fs::write(format!("{dir}/quorum.key"), b"quorum key").unwrap();

	let socket = SocketAddress::new_unix(format!("{dir}/enclave.sock"));
	let result = tokio::time::timeout(
		EXECUTE_TIMEOUT,
		Reaper::execute(&handles, Box::new(MockNsm::new()), socket, None),
	)
	.await
	.expect("the reaper did not shut down");
	after(dir);
	result
}

#[tokio::test(flavor = "multi_thread")]
async fn reaper_shuts_down_when_the_pivot_cannot_spawn() {
	let dir = "/tmp/reaper_pivot_spawn_failure";
	// A directory exists at the pivot path, so the reaper tries to spawn it.
	let pivot_dir = "/tmp/reaper_pivot_spawn_failure_pivot";
	std::fs::create_dir_all(pivot_dir).unwrap();
	let _pivot_dir = PathWrapper::from(pivot_dir);
	let result = execute_booted(
		dir,
		pivot_dir.to_string(),
		&ManifestEnvelope::default(),
		|_| (),
		|_| (),
	)
	.await;
	assert!(matches!(result, Err(PivotError::Spawn(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reaper_shuts_down_when_a_bridge_cannot_start() {
	let mut manifest_envelope = ManifestEnvelope::default();
	manifest_envelope.manifest.pivot.bridge_config =
		vec![BridgeConfig::Client { port: 443, host: None }];

	// The pivot loops forever, so the reaper returns only if it never
	// starts it.
	let result = execute_booted(
		"/tmp/reaper_bridge_failure",
		PIVOT_LOOP_PATH.to_string(),
		&manifest_envelope,
		|_| (),
		|_| (),
	)
	.await;
	assert!(
		matches!(
			result,
			Err(PivotError::Bridge(_) | PivotError::EgressNotSupported)
		),
		"{result:?}"
	);
}

#[tokio::test(flavor = "multi_thread")]
async fn reaper_shuts_down_and_releases_every_server_bridge_when_one_cannot_bind()
 {
	let mut manifest_envelope = ManifestEnvelope::default();
	manifest_envelope.manifest.pivot.bridge_config = [4566, 4567]
		.map(|port| BridgeConfig::Server {
			port,
			host: "localhost".to_string(),
		})
		.to_vec();

	// A non-empty directory at the bridge's socket path makes its bind fail.
	let result = execute_booted(
		"/tmp/reaper_server_bridge_bind_failure",
		PIVOT_LOOP_PATH.to_string(),
		&manifest_envelope,
		|dir| {
			std::fs::create_dir_all(format!(
				"{dir}/enclave.sock.4567.appsock/occupied"
			))
			.unwrap();
		},
		|dir| {
			let bound = format!("{dir}/enclave.sock.4566.appsock");
			assert!(std::os::unix::net::UnixStream::connect(bound).is_err());
		},
	)
	.await;
	assert!(
		matches!(result, Err(PivotError::Bridge(IOError::StdIoError(_)))),
		"{result:?}"
	);
}
