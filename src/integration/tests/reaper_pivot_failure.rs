//! The reaper shuts down, rather than aborting, when it cannot start the
//! pivot or its bridges after boot.

use std::time::Duration;

use integration::PIVOT_LOOP_PATH;
use qos_core::{
	handles::Handles,
	io::SocketAddress,
	protocol::services::boot::{BridgeConfig, ManifestEnvelope},
	reaper::{PivotError, Reaper},
};
use qos_nsm::mock::MockNsm;
use qos_test_primitives::PathWrapper;

const EXECUTE_TIMEOUT: Duration = Duration::from_secs(30);

/// Run the reaper in `dir` with `manifest_envelope`, a quorum key and the
/// pivot at `pivot_path` in place, and wait for it to return.
async fn execute_booted(
	dir: &str,
	pivot_path: String,
	manifest_envelope: &ManifestEnvelope,
) -> Result<(), PivotError> {
	drop(std::fs::remove_dir_all(dir));
	std::fs::create_dir_all(dir).unwrap();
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
	tokio::time::timeout(
		EXECUTE_TIMEOUT,
		Reaper::execute(&handles, Box::new(MockNsm::new()), socket, None),
	)
	.await
	.expect("the reaper did not shut down")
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
