use std::net::SocketAddr;

use futures::future::join_all;
use tokio::{
	io::copy_bidirectional,
	net::{TcpListener, TcpStream},
	task::JoinHandle,
};

use crate::io::SocketAddress;

use super::{IOError, Listener, Stream, StreamPool};

/// A bridge implementing streaming connectivity TCP -> VSOCK -> TCP in either direction
pub struct HostBridge {
	stream_pool: StreamPool,
	host_addr: SocketAddr,
}

impl HostBridge {
	/// Create a new `HostBridge` with given `StreamPool` VSOCK connections and target `SocketAddr`.
	/// NOTE: bridge operation is decided by run calls e.g. `tcp_to_vsock`.
	///
	/// # Errors
	///
	/// Returns [`IOError::BridgePortOutOfRange`] if the pool size plus the
	/// start port is not below `u16::MAX`.
	pub fn new(
		stream_pool: StreamPool,
		host_addr: SocketAddr,
	) -> Result<Self, IOError> {
		if !bridge_ports_fit(stream_pool.len(), host_addr.port()) {
			return Err(IOError::BridgePortOutOfRange);
		}
		Ok(Self { stream_pool, host_addr })
	}

	/// Create a TCP to VSOCK bridge using the provided `StreamPool` and `SocketAddr` from constructor.
	/// This consumes the `HostBridge` instance and starts background tasks that only return on unrecoverable errors.
	/// NOTE: this spawns a standalone tasks and *DOES NOT WAIT* for completion.
	pub fn tcp_to_vsock(self) {
		println!("starting tcp to vsock host bridge @ {}", self.host_addr);
		tokio::spawn(async move {
			let streams = self.stream_pool.to_streams();
			let mut tasks = Vec::new();
			let mut host_addr = self.host_addr;

			for stream in streams {
				println!("tcp to vsock bridge listening on {host_addr}");
				tasks.push(tokio::spawn(tcp_to_vsock(stream, host_addr)));
				// bump port by 1 for next listener
				host_addr.set_port(host_addr.port().saturating_add(1));
			}

			await_all(tasks).await;
		});
	}

	/// Create a VSOCK to TCP bridge using the provided `StreamPool` and
	/// `SocketAddr` from constructor. This consumes the `HostBridge`
	/// instance and starts background tasks that only return on
	/// unrecoverable errors.
	/// NOTE: this spawns a standalone tasks and *DOES NOT WAIT* for
	/// completion.
	///
	/// # Errors
	///
	/// Returns [`IOError`] if the stream pool fails to bind its listeners.
	pub fn vsock_to_tcp(self) -> Result<(), IOError> {
		self.listen().map(ListeningBridge::vsock_to_tcp)
	}

	/// Bind the VSOCK listeners of a VSOCK to TCP bridge without serving
	/// them, so a caller can bind several bridges before starting any.
	///
	/// # Errors
	///
	/// Returns [`IOError`] if a listener cannot bind.
	pub(crate) fn listen(self) -> Result<ListeningBridge, IOError> {
		Ok(ListeningBridge {
			listeners: self.stream_pool.listen()?,
			host_addr: self.host_addr,
		})
	}
}

/// A VSOCK to TCP bridge whose listeners are bound. Dropping it releases them.
pub(crate) struct ListeningBridge {
	listeners: Vec<Listener>,
	host_addr: SocketAddr,
}

impl ListeningBridge {
	/// Spawn tasks that bridge each bound listener to its TCP port, and
	/// return without waiting for them.
	pub(crate) fn vsock_to_tcp(self) {
		println!("starting vsock to tcp host bridge @ {}", self.host_addr);
		let listeners = self.listeners;
		tokio::spawn(async move {
			let mut tasks = Vec::new();
			let mut host_addr = self.host_addr;

			for listener in listeners {
				println!(
					"vsock to tcp bridge listening on {}",
					listener.addr()
				);
				tasks.push(tokio::spawn(vsock_to_tcp(listener, host_addr)));
				// bump port by 1 for next listener
				host_addr.set_port(host_addr.port().saturating_add(1));
			}

			await_all(tasks).await;
		});
	}
}

/// Whether a bridge of `pool_len` streams from `port` has its ports below
/// `u16::MAX`.
pub(crate) fn bridge_ports_fit(pool_len: usize, port: u16) -> bool {
	pool_len.saturating_add(usize::from(port)) < usize::from(u16::MAX)
}

async fn await_all(tasks: Vec<JoinHandle<Result<(), IOError>>>) {
	let results = join_all(tasks).await;

	for result in results {
		match result {
			Err(err) => eprintln!("error on task joining: {err:?}"),
			Ok(result) => match result {
				Ok(()) => println!(
					"tcp to vsock bridge host exit, no errors. This shouldn't happen"
				),
				Err(err) => eprintln!("error in task: {err:?}"),
			},
		}
	}
}

// bridge tcp to vsock in an endless loop with immediate retry on errors
async fn tcp_to_vsock(
	enclave_stream: Stream,
	host_addr: SocketAddr,
) -> Result<(), IOError> {
	let listener = TcpListener::bind(host_addr).await?;

	loop {
		let mut tcp_stream = match listener.accept().await {
			Ok((value, _)) => value,
			Err(err) => {
				eprintln!(
					"error accepting connection on tcp addr {host_addr}: {err:?}"
				);
				continue;
			}
		};

		let mut stream = Stream::from(&enclave_stream);
		tokio::spawn(async move {
			if let Err(err) = stream.connect().await {
				eprintln!(
					"error connecting to VSOCK @ {} error: {err:?}",
					stream
						.address()
						.unwrap_or(&SocketAddress::new_unix("unknown")),
				);
				return;
			}

			// see https://github.com/rust-vmm/vhost-device/issues/963
			#[cfg(feature = "qemu")]
			tokio::time::sleep(std::time::Duration::from_secs(1)).await;

			if let Err(err) =
				copy_bidirectional(&mut tcp_stream, &mut stream).await
			{
				eprintln!("error on tcp to vsock stream bridge: {err:?}");
			}
		});
	}
}

// bridge vsock_to_tcp in an endless loop with immediate retry on errors
async fn vsock_to_tcp(
	enclave_listener: Listener,
	host_addr: SocketAddr,
) -> Result<(), IOError> {
	loop {
		let mut enclave_stream = match enclave_listener.accept().await {
			Ok(value) => value,
			Err(err) => {
				eprintln!("error accepting connection on vsock: {err:?}");
				continue;
			}
		};

		tokio::spawn(async move {
			let mut tcp_stream = match TcpStream::connect(host_addr).await {
				Ok(value) => value,
				Err(err) => {
					eprintln!(
						"error connecting to tcp addr {host_addr}: {err:?}"
					);
					return;
				}
			};

			if let Err(err) =
				copy_bidirectional(&mut enclave_stream, &mut tcp_stream).await
			{
				eprintln!("error on vsock to tcp stream bridge: {err:?}");
			}
		});
	}
}
