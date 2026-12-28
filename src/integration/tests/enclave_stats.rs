use std::{
	fs,
	io::Read,
	net::{Ipv4Addr, SocketAddr},
	process::Command,
	time::{Duration, Instant},
};

use integration::{
	PIVOT_ABORT_PATH, QOS_CLIENT_PATH, wait_for_tcp_sock, wait_for_usock,
};
use qos_core::{
	handles::Handles,
	io::{SocketAddress, StreamPool},
	protocol::{
		msg::{ProtocolMsg, ProtocolMsgEncoding},
		services::boot::{
			ManifestEnvelope, ManifestV1, PivotConfig, RestartPolicy,
		},
	},
	reaper::Reaper,
	server::{RequestProcessor, SocketServer},
	stats::{EnclaveStats, ResourceUsage},
};
use qos_host::host::HostServer;
use qos_nsm::mock::MockNsm;
use qos_test_primitives::{PathWrapper, find_free_port};

const RESTART_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

fn get_stats(base_url: &str) -> EnclaveStats {
	ureq::get(&format!("{base_url}/enclave-stats"))
		.call()
		.unwrap()
		.into_json()
		.unwrap()
}

fn request_stats(
	base_url: &str,
	encoding: ProtocolMsgEncoding,
) -> EnclaveStats {
	let request = ProtocolMsg::StatsRequest.to_wire(encoding).unwrap();
	let mut response = Vec::new();
	ureq::post(&format!("{base_url}/message"))
		.send_bytes(&request)
		.unwrap()
		.into_reader()
		.read_to_end(&mut response)
		.unwrap();

	match ProtocolMsg::from_wire(&response).unwrap() {
		(ProtocolMsg::StatsResponse(stats), detected) => {
			assert_eq!(detected, encoding);
			stats
		}
		other => panic!("unexpected response: {other:?}"),
	}
}

fn assert_resources(stats: EnclaveStats) {
	if cfg!(target_os = "linux") {
		let usage = stats.resources.expect("Linux has /proc");
		assert!(usage.uptime_ms > 0);
		assert!(usage.cpu_time_ms > 0);
		assert!(usage.memory_available_bytes > 0);
		assert!(usage.memory_available_bytes <= usage.memory_total_bytes);
	} else {
		assert_eq!(stats.resources, None);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn enclave_stats_reports_resources_and_pivot_restarts() {
	let test_dir = PathWrapper::from(format!(
		"/tmp/qos_enclave_stats_{}",
		std::process::id()
	));
	fs::create_dir_all(&test_dir).unwrap();

	let socket_path = test_dir.join("enclave.sock");
	let secret_path = test_dir.join("qos.secret");
	let handles = Handles::new(
		test_dir.join("eph.key").display().to_string(),
		secret_path.display().to_string(),
		test_dir.join("qos.manifest").display().to_string(),
		PIVOT_ABORT_PATH.to_string(),
	);

	// Everything needed to pivot, except the quorum key.
	handles
		.put_manifest_envelope(ManifestEnvelope {
			manifest: ManifestV1 {
				pivot: PivotConfig {
					restart: RestartPolicy::Always,
					..Default::default()
				},
				..Default::default()
			},
			..Default::default()
		})
		.unwrap();

	let enclave_socket = SocketAddress::new_unix(&socket_path);
	let reaper_task = tokio::spawn(async move {
		Reaper::execute(
			&handles,
			Box::new(MockNsm::new()),
			enclave_socket,
			None,
		)
		.await;
	});

	let host_addr =
		SocketAddr::new(Ipv4Addr::LOCALHOST.into(), find_free_port().unwrap());
	let host_task = tokio::spawn(
		HostServer::new(
			SocketAddress::new_unix(&socket_path),
			Duration::from_secs(1),
			host_addr,
			None,
		)
		.serve(),
	);

	wait_for_usock(&socket_path).await;
	wait_for_tcp_sock(&host_addr).await;
	let base_url = format!("http://{host_addr}/qos");

	assert_eq!(get_stats(&base_url).pivot_restarts, 0);

	// The quorum key makes the reaper start the pivot, which always aborts.
	fs::write(&secret_path, b"test secret material").unwrap();

	let deadline = Instant::now() + RESTART_TIMEOUT;
	while get_stats(&base_url).pivot_restarts < 2 {
		assert!(Instant::now() < deadline, "pivot was not restarted twice");
		tokio::time::sleep(POLL_INTERVAL).await;
	}
	assert_resources(get_stats(&base_url));

	for encoding in [ProtocolMsgEncoding::Json, ProtocolMsgEncoding::Borsh] {
		let stats = request_stats(&base_url, encoding);
		assert!(stats.pivot_restarts >= 2);
		assert_resources(stats);
	}

	host_task.abort();
	reaper_task.abort();
}

/// Enclave that answers every stats request with the same values.
#[derive(Clone)]
struct FixedStatsEnclave(EnclaveStats);

impl RequestProcessor for FixedStatsEnclave {
	async fn process(&self, request: &[u8]) -> Vec<u8> {
		let (request, encoding) = ProtocolMsg::from_wire(request).unwrap();
		assert_eq!(request, ProtocolMsg::StatsRequest);
		ProtocolMsg::StatsResponse(self.0).to_wire(encoding).unwrap()
	}
}

async fn run_enclave_stats_command(name: &str, stats: EnclaveStats) -> String {
	let socket_path = PathWrapper::from(format!(
		"/tmp/qos_client_enclave_stats_{name}_{}.sock",
		std::process::id()
	));
	let _enclave = SocketServer::listen_all(
		StreamPool::single(SocketAddress::new_unix(&socket_path)).unwrap(),
		FixedStatsEnclave(stats),
		1,
	)
	.unwrap();

	let host_addr =
		SocketAddr::new(Ipv4Addr::LOCALHOST.into(), find_free_port().unwrap());
	let host_task = tokio::spawn(
		HostServer::new(
			SocketAddress::new_unix(&socket_path),
			Duration::from_secs(1),
			host_addr,
			None,
		)
		.serve(),
	);
	wait_for_tcp_sock(&host_addr).await;

	let output = Command::new(QOS_CLIENT_PATH)
		.args([
			"enclave-stats",
			"--host-ip",
			&host_addr.ip().to_string(),
			"--host-port",
			&host_addr.port().to_string(),
		])
		.output()
		.unwrap();
	host_task.abort();

	assert!(output.status.success(), "{output:?}");
	String::from_utf8(output.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn qos_client_prints_enclave_stats() {
	let sampled = EnclaveStats {
		resources: Some(ResourceUsage {
			uptime_ms: 20_050,
			cpu_time_ms: 16_100,
			memory_total_bytes: 2_097_152_000,
			memory_available_bytes: 1_048_576_000,
		}),
		pivot_restarts: 3,
	};
	assert_eq!(
		run_enclave_stats_command("sampled", sampled).await,
		"\
Pivot restarts:   3
Sampled at:       20050 ms after boot
CPU time:         16100 ms
Memory total:     2097152000 bytes
Memory available: 1048576000 bytes
"
	);

	let unsampled = EnclaveStats { resources: None, pivot_restarts: 3 };
	assert_eq!(
		run_enclave_stats_command("unsampled", unsampled).await,
		"\
Pivot restarts:   3
No CPU and memory sample available
"
	);
}
