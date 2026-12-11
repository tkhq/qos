//! The Reaper is responsible for initializing the enclave's primary
//! processes. Concretely it spawns the enclave server and launches the "pivot"
//! executable once it becomes available in the file system.
//!
//! The pivot is an executable the enclave runs to initialize the secure
//! applications.
use std::{
	fs,
	net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
	process::Stdio,
	sync::{Arc, RwLock},
	time::Duration,
};

use qos_nsm::NsmProvider;
use tokio::{
	io::{AsyncBufReadExt, BufReader},
	process::{Child, Command},
};

use crate::{
	handles::Handles,
	io::{HostBridge, IOError, SocketAddress, StreamPool},
	protocol::{
		ProtocolError, ProtocolPhase, ProtocolState,
		processor::ProtocolProcessor,
		services::boot::{BridgeConfig, RestartPolicy},
	},
	server::SocketServer,
};

/// Delay for restarting the pivot app if the process exits.
pub const REAPER_RESTART_DELAY: Duration = Duration::from_millis(50);
/// Delay until the reaper exits after pivot app with a Never restart policy
/// exits.
pub const REAPER_EXIT_DELAY: Duration = Duration::from_secs(3);

const REAPER_STATE_CHECK_DELAY: Duration = Duration::from_millis(100);
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

// runs the enclave vsock setup server for qos_host communication, waiting for manifest/pivot
// executed as a task from `Reaper::execute`
async fn run_server(
	server_state: Arc<RwLock<InterState>>,
	handles: Handles,
	nsm: Box<dyn NsmProvider + Send>,
	core_socket: SocketAddress,
	test_only_init_phase_override: Option<ProtocolPhase>,
) {
	let mut protocol_state =
		ProtocolState::new(nsm, handles.clone(), test_only_init_phase_override);
	if matches!(core_socket, SocketAddress::Unix(_)) {
		protocol_state.client_bridges = false;
	}
	let protocol_state = protocol_state.shared();
	let core_pool = StreamPool::single(core_socket)
		.expect("unable to create single socket core pool");
	// send a shared version of state and the async pool to each processor
	let protocol_processor = ProtocolProcessor::new(protocol_state);

	// listen on the protocol server
	let _protocol_server =
		SocketServer::listen_all(core_pool, protocol_processor, 1)
			.expect("unable to get listen task list for protocol server");

	println!("Reaper::server running");
	while *server_state.read().unwrap() != InterState::Quitting {
		tokio::time::sleep(REAPER_STATE_CHECK_DELAY).await;
	}

	println!("Reaper::server shutdown");
}

// runs configured bridges based on `BridgeConfig` so that apps can use any TCP based protocol without worrying about VSOCK
// communication. This is started if `PivotConfig::bridge_config` has any members defined.
// uses the enclave core socket and given pivot host port to construct the VSOCK to TCP bridge for server side
// and opens a fully transparent egress if client side is set.
fn run_bridges(
	core_socket: &SocketAddress,
	bridges: &[BridgeConfig],
) -> Result<(), PivotError> {
	// do nothing if we're not asked to provide bridging
	if bridges.is_empty() {
		println!("skipping host bridge, not configured");
		return Ok(());
	}

	// Bind every server bridge before starting any, so a failed start drops
	// the listeners already bound.
	let mut servers = Vec::new();
	let mut egress_enabled = false;
	for bc in bridges {
		match bc {
			BridgeConfig::Server { port, host: _ } => {
				let app_socket =
					core_socket.with_port(*port).map_err(PivotError::Bridge)?;
				let host_addr: SocketAddr =
					SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port).into();
				let app_pool = StreamPool::single(app_socket)
					.map_err(PivotError::Bridge)?;
				servers.push(
					HostBridge::new(app_pool, host_addr)
						.and_then(HostBridge::listen)
						.map_err(PivotError::Bridge)?,
				);
			}
			// only run one instance as it covers ALL ports, the others are for firewalls
			BridgeConfig::Client { port: _, host: _ } => egress_enabled = true,
		}
	}

	if egress_enabled {
		run_egress_bridge(core_socket)?;
	}
	for server in servers {
		server.vsock_to_tcp();
	}

	Ok(())
}

#[cfg(not(feature = "egress"))]
fn run_egress_bridge(_core_socket: &SocketAddress) -> Result<(), PivotError> {
	Err(PivotError::EgressNotSupported)
}

// run the transparent host egress
#[cfg(feature = "egress")]
fn run_egress_bridge(core_socket: &SocketAddress) -> Result<(), PivotError> {
	let cid = core_socket.vsock().map_err(PivotError::Bridge)?.cid();

	crate::egress::run_looping(
		"/egress",
		&format!("--cid {cid} --vsock-to-host false"),
	);
	Ok(())
}

fn reprint_pivot_output(child: &mut Child) {
	let stdout = child.stdout.take().expect("failed to get pivot stdout");
	let stderr = child.stderr.take().expect("failed to get pivot stderr");

	let stdout_reader = BufReader::new(stdout);
	let stderr_reader = BufReader::new(stderr);

	tokio::spawn(async move {
		let mut stdout_lines = stdout_reader.lines();
		let mut stderr_lines = stderr_reader.lines();

		loop {
			tokio::select! {
				line = stdout_lines.next_line() => {
					match line {
						Ok(Some(line)) => println!("PIVOT[OUT]: {line}"),
						Ok(None) => break, // process exit
						Err(e) => eprintln!("error reading pivot stdout: {e}"),
					}
				}
				line = stderr_lines.next_line() => {
					match line {
						Ok(Some(line)) => eprintln!("PIVOT[ERR]: {line}"),
						Ok(None) => break, // process exit
						Err(e) => eprintln!("error reading pivot stderr: {e}"),
					}
				}
			}
		}
	});
}

fn resolv_conf_with_nameservers(resolvers: &[IpAddr]) -> String {
	let mut output = String::new();
	for resolver in resolvers {
		output.push_str("nameserver ");
		output.push_str(&resolver.to_string());
		output.push('\n');
	}
	output
}

fn write_resolv_conf(resolvers: &[IpAddr]) -> std::io::Result<()> {
	fs::write(RESOLV_CONF_PATH, resolv_conf_with_nameservers(resolvers))
}

/// Why the reaper could not start or wait on the pivot after boot.
#[derive(Debug)]
pub enum PivotError {
	/// The booted manifest could not be read.
	Manifest(ProtocolError),
	/// The manifest's DNS resolvers could not be written.
	ResolvConf(std::io::Error),
	/// A bridge the manifest asks for could not start.
	Bridge(IOError),
	/// The manifest asks for a client bridge on an enclave built without
	/// egress support.
	EgressNotSupported,
	/// The pivot binary could not be started.
	Spawn(std::io::Error),
	/// The pivot could not be waited on.
	Wait(std::io::Error),
}

impl std::error::Error for PivotError {}

impl std::fmt::Display for PivotError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Manifest(e) => write!(f, "failed to read manifest: {e}"),
			Self::ResolvConf(e) => {
				write!(f, "failed to write {RESOLV_CONF_PATH}: {e}")
			}
			Self::Bridge(e) => write!(f, "failed to start bridge: {e:?}"),
			Self::EgressNotSupported => {
				write!(f, "client bridge needs an enclave built with egress")
			}
			Self::Spawn(e) => write!(f, "failed to spawn pivot: {e}"),
			Self::Wait(e) => write!(f, "failed to wait on pivot: {e}"),
		}
	}
}

async fn run_pivot(
	handles: &Handles,
	core_socket: &SocketAddress,
) -> Result<(), PivotError> {
	let manifest = handles
		.get_manifest_envelope()
		.map_err(PivotError::Manifest)?
		.manifest();
	let restart = manifest.restart();

	if let Some(dns_config) = manifest.dns_config() {
		write_resolv_conf(&dns_config.resolvers)
			.map_err(PivotError::ResolvConf)?;
	}

	// if the app indicates the need for the VSOCK -> TCP bridge, run it as another task
	run_bridges(core_socket, manifest.bridge_config())?;

	let mut pivot = Command::new(handles.pivot_path());
	pivot.env_clear();
	pivot.args(manifest.args());
	// Only pipe pivot output when it will be drained below.
	if manifest.debug_mode() {
		pivot.stdout(Stdio::piped()).stderr(Stdio::piped());
	} else {
		pivot.stdout(Stdio::null()).stderr(Stdio::null());
	}

	loop {
		let mut child = pivot.spawn().map_err(PivotError::Spawn)?;
		// print pivot stderr and stdout if in debug mode
		// *NOTE*: this requires `DEBUG` and `LOGS` env vars set when booting the enclave itself. If not, nothing will be visible
		if manifest.debug_mode() {
			reprint_pivot_output(&mut child);
		}

		let status = child.wait().await.map_err(PivotError::Wait)?;

		println!("Pivot exited with status: {status}");
		// pause to ensure OS has enough time to clean up resources
		// before restarting
		tokio::time::sleep(REAPER_RESTART_DELAY).await;

		match restart {
			RestartPolicy::Always => {}
			RestartPolicy::Never => return Ok(()),
		}
		println!("Restarting pivot ...");
	}
}

/// Primary entry point for running the enclave. Coordinates spawning the server
/// and pivot binary.
pub struct Reaper;
impl Reaper {
	/// Run the Reaper, with the given shutdown oneshot channel Receiver. If a signal is passed (regardless of value)
	/// the Reaper will shut down and clean up the server. It is the responsibility of the caller to send the shutdown
	/// signal.
	///
	/// # Errors
	///
	/// Returns [`PivotError`] if the pivot cannot be started or waited on,
	/// after the Reaper shuts down as it does when the pivot exits.
	///
	/// # Panics
	///
	/// - If the lock on the state shared with the server task is poisoned.
	pub async fn execute(
		handles: &Handles,
		nsm: Box<dyn NsmProvider + Send>,
		core_socket: SocketAddress,
		test_only_init_phase_override: Option<ProtocolPhase>,
	) -> Result<(), PivotError> {
		// state switch to communicate between pivot run task (here) and run_server task
		// we need to establish
		let inter_state = Arc::new(RwLock::new(InterState::Booting));
		let server_state = inter_state.clone();

		let server_worker = tokio::spawn(run_server(
			server_state,
			handles.clone(),
			nsm,
			core_socket.clone(),
			test_only_init_phase_override,
		));

		loop {
			let server_state = *inter_state.read().unwrap();
			// helper for integration tests and manual runs aka qos_core binary
			if server_state == InterState::Quitting {
				eprintln!("quit called by ctrl+c");
				std::process::exit(1);
			}

			if handles.quorum_key_exists()
				&& handles.pivot_exists()
				&& handles.manifest_envelope_exists()
			{
				// The state required to pivot exists, so we can break this
				// holding pattern and start the pivot.
				break;
			}

			eprintln!("Reaper::execute waiting for pivot and manifest");
			tokio::time::sleep(REAPER_STATE_CHECK_DELAY).await;
		}

		println!("Reaper::execute about to spawn pivot");

		let pivot = run_pivot(handles, &core_socket).await;

		*inter_state.write().unwrap() = InterState::Quitting;

		tokio::time::sleep(REAPER_EXIT_DELAY).await;

		if let Err(err) = server_worker.await {
			eprintln!("Reaper::execute server_worker join error: {err:?}");
		}

		println!("Reaper exiting ... ");
		pivot
	}
}

// basic helper for x-thread comms in Reaper
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterState {
	// We're booting, no pivot yet
	Booting,
	// We're quitting (ctrl+c for tests and such)
	Quitting,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn resolv_conf_write_uses_configured_nameservers() {
		let resolvers = ["1.1.1.1", "2606:4700:4700::1111"]
			.into_iter()
			.map(|resolver| resolver.parse().unwrap())
			.collect::<Vec<IpAddr>>();

		assert_eq!(
			resolv_conf_with_nameservers(&resolvers),
			"nameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\n"
		);
	}

	#[test]
	fn resolv_conf_write_supports_empty_resolver_list() {
		assert_eq!(resolv_conf_with_nameservers(&[]), "");
	}
}

// See qos_test/tests/async_reaper for more tests
