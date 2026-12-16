//! qos-bridge host server

use std::{
	net::{Ipv4Addr, SocketAddr},
	time::Duration,
};

use qos_core::{
	io::{HostBridge, SocketAddress, StreamPool},
	protocol::services::boot::BridgeConfig,
};
use qos_host::{ENCLAVE_INFO, EnclaveInfo};

/// Host server implementation using `HostBridge::tcp_to_vsock`
pub struct BridgeServer {
	socket_placeholder: SocketAddress,
	info_url: String,
	host_port_override: Option<u16>,
	#[allow(unused)]
	egress_bin_path: Option<String>,
}

impl BridgeServer {
	/// Create a new `BridgeServer` with  the given core socket placeholder, `control_url` and override port for local running
	#[must_use]
	pub fn new(
		socket_placeholder: SocketAddress,
		control_url: String,
		host_port_override: Option<u16>,
		egress_bin_path: Option<String>,
	) -> Self {
		Self {
			socket_placeholder,
			info_url: control_url + ENCLAVE_INFO,
			host_port_override,
			egress_bin_path,
		}
	}

	/// Start the host side of the bridge, taking configuration from the enclave
	/// # Panics
	/// Panics if enclave info response fails to parse
	pub async fn serve(&self) {
		loop {
			match tokio::task::block_in_place(|| {
				ureq::get(&self.info_url)
					.timeout(Duration::from_secs(1))
					.call()
					.map_err(Box::new)
			}) {
				Ok(info) => {
					if let Some(me) = info
						.into_json::<EnclaveInfo>()
						.expect("unable to parse enclave info response")
						.manifest_envelope
					{
						let manifest = me.manifest();
						break self.run_bridges(manifest.bridge_config());
					}
				}
				Err(err) => eprintln!("unable to query enclave: {err}"),
			}

			println!("retrying enclave info query in 5s");
			tokio::time::sleep(Duration::from_secs(5)).await;
		}
	}

	// overrides `port` with `Self::host_port_override` if set
	fn host_port(&self, port: u16) -> u16 {
		self.host_port_override.unwrap_or(port)
	}

	fn run_bridges(&self, configs: &[BridgeConfig]) {
		let mut egress_enabled = false;

		for config in configs {
			match config {
				BridgeConfig::Client { port: _, host: _ } => {
					// NOTE: we ignore the host and port here as they are meant for firewall rules
					// TODO: figure out how to actually handle the firewall rules, see TVC-25

					// only run one instance as it covers ALL ports, the others are for firewalls
					if !egress_enabled {
						egress_enabled = true;
						self.run_egress_host_bridge();
					}
				}
				BridgeConfig::Server { port, host } => {
					self.run_ingress_bridge(
						config.port(),
						self.host_port(*port),
						host,
					);
				}
			}
		}
	}

	// dummy placeholder
	#[cfg(not(feature = "egress"))]
	#[allow(clippy::unused_self)]
	fn run_egress_host_bridge(&self) {
		panic!("unable to run egress without vm feature and vsock support");
	}

	// run the transparent host egress as separate binary, non-blocking
	#[cfg(feature = "egress")]
	fn run_egress_host_bridge(&self) {
		let Ok(vsock) = self.socket_placeholder.vsock() else {
			eprintln!("egress host bridge needs a VSOCK socket");
			return;
		};
		let cid = vsock.cid();
		let flags = qos_core::io::vsock_svm_flags(vsock); // ensure we copy the flags as set
		let vsock_to_host = flags == qos_core::io::VMADDR_FLAG_TO_HOST;
		let egress_bin_path: &str =
			self.egress_bin_path.as_deref().unwrap_or("/qos_egress");
		let args = &format!(
			"--egress-host --cid {cid} --vsock-to-host {vsock_to_host}",
		);

		println!("running egress bridge binary: {egress_bin_path} {args}");
		qos_core::egress::run_looping(egress_bin_path, &args);
	}

	fn run_ingress_bridge(
		&self,
		core_port: u16,
		host_port: u16,
		host_ip_str: &str,
	) {
		// derive the app socket, for vsock just use the app host port with same CID as the enclave socket,
		// with usock just add "<port>.appsock" suffix
		let app_socket = match self.socket_placeholder.with_port(core_port) {
			Ok(value) => value,
			Err(err) => {
				eprintln!(
					"unable to derive app socket from enclave socket: {err:?}, tcp to vsock bridge will not start"
				);
				return;
			}
		};

		let app_pool = match StreamPool::single(app_socket) {
			Ok(value) => value,
			Err(err) => {
				eprintln!(
					"unable to create new app socket pool: {err:?}, tcp to vsock bridge will not start"
				);
				return;
			}
		};

		let Ok(host_ip) = host_ip_str.parse::<Ipv4Addr>() else {
			eprintln!(
				"unable to parse host ip for bridge configuration: {host_ip_str}"
			);
			return;
		};
		let host_addr = SocketAddr::new(host_ip.into(), host_port);

		match HostBridge::new(app_pool, host_addr) {
			Ok(bridge) => bridge.tcp_to_vsock(),
			Err(err) => eprintln!(
				"unable to bridge {host_addr}: {err:?}, tcp to vsock bridge will not start"
			),
		}
	}
}
