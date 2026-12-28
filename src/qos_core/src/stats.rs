//! CPU and memory use of the running enclave.
//!
//! The Nitro host cannot measure what happens inside the enclave, so the
//! enclave samples itself and reports the result over the QOS protocol.

use std::{
	fs, io,
	sync::{Arc, RwLock},
	time::Duration,
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
const PROC_UPTIME_PATH: &str = "/proc/uptime";
const PROC_STAT_PATH: &str = "/proc/stat";
const PROC_MEMINFO_PATH: &str = "/proc/meminfo";

/// Unit of the CPU times in `/proc/stat`. Fixed at 100 by the Linux userspace
/// ABI on `x86_64` and `aarch64`, whatever the kernel's internal tick rate.
const USER_HZ: u64 = 100;
const MS_PER_SECOND: u64 = 1000;
const MS_PER_HUNDREDTH: u64 = MS_PER_SECOND / 100;
const MS_PER_TICK: u64 = MS_PER_SECOND / USER_HZ;
const BYTES_PER_KB: u64 = 1024;

/// Resource use and pivot restarts of the whole enclave: kernel, QOS and pivot
/// together.
///
/// These values are NOT attested. They reach the caller through `qos_host`,
/// which can alter them, so treat them as informational only.
///
/// The Borsh encoding is positional, so adding a field here or in
/// [`ResourceUsage`] breaks Borsh callers of other QOS versions.
#[derive(
	Debug,
	Clone,
	Copy,
	PartialEq,
	Eq,
	Default,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct EnclaveStats {
	/// Most recent sample. `None` until the first sample and whenever the
	/// latest attempt failed.
	pub resources: Option<ResourceUsage>,
	/// Times the pivot was started again after exiting, since enclave boot.
	#[serde(with = "qos_json::string_or_numeric")]
	pub pivot_restarts: u64,
}

/// One sample of the enclave's CPU and memory use, refreshed about every 10
/// seconds.
///
/// The average number of busy CPUs between two samples is the change in
/// `cpu_time_ms` divided by the change in `uptime_ms`. An unchanged `uptime_ms`
/// means there is no new sample yet, a lower one means the enclave rebooted. A
/// reboot goes unnoticed if the new uptime has already passed the old one.
#[derive(
	Debug,
	Clone,
	Copy,
	PartialEq,
	Eq,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct ResourceUsage {
	/// Time from enclave boot to this sample.
	#[serde(with = "qos_json::string_or_numeric")]
	pub uptime_ms: u64,
	/// CPU time used since boot, summed over all CPUs. Excludes idle, iowait
	/// and steal.
	#[serde(with = "qos_json::string_or_numeric")]
	pub cpu_time_ms: u64,
	/// Memory usable by the enclave (`MemTotal`).
	#[serde(with = "qos_json::string_or_numeric")]
	pub memory_total_bytes: u64,
	/// Memory that can still be allocated without swapping (`MemAvailable`).
	#[serde(with = "qos_json::string_or_numeric")]
	pub memory_available_bytes: u64,
}

pub(crate) type SharedStats = Arc<RwLock<EnclaveStats>>;

pub(crate) async fn run_sampler(stats: SharedStats) {
	sample_every(SAMPLE_INTERVAL, read_resource_usage, stats).await;
}

async fn sample_every(
	interval: Duration,
	read: impl Fn() -> io::Result<ResourceUsage>,
	stats: SharedStats,
) {
	loop {
		let resources = read()
			.inspect_err(|e| eprintln!("error sampling enclave stats: {e}"))
			.ok();
		stats.write().unwrap().resources = resources;

		tokio::time::sleep(interval).await;
	}
}

fn read_resource_usage() -> io::Result<ResourceUsage> {
	let uptime = fs::read_to_string(PROC_UPTIME_PATH)?;
	let stat = fs::read_to_string(PROC_STAT_PATH)?;
	let meminfo = fs::read_to_string(PROC_MEMINFO_PATH)?;

	parse_resource_usage(&uptime, &stat, &meminfo).ok_or_else(|| {
		io::Error::new(
			io::ErrorKind::InvalidData,
			format!(
				"unable to parse {PROC_UPTIME_PATH}, {PROC_STAT_PATH} or {PROC_MEMINFO_PATH}"
			),
		)
	})
}

fn parse_resource_usage(
	uptime: &str,
	stat: &str,
	meminfo: &str,
) -> Option<ResourceUsage> {
	Some(ResourceUsage {
		uptime_ms: parse_uptime_ms(uptime)?,
		cpu_time_ms: parse_cpu_time_ms(stat)?,
		memory_total_bytes: parse_meminfo_bytes(meminfo, "MemTotal:")?,
		memory_available_bytes: parse_meminfo_bytes(meminfo, "MemAvailable:")?,
	})
}

fn parse_uptime_ms(uptime: &str) -> Option<u64> {
	// "<uptime> <idle>", both in seconds with exactly two decimals.
	let (seconds, hundredths) =
		uptime.split_whitespace().next()?.split_once('.')?;
	if hundredths.len() != 2 {
		return None;
	}

	seconds
		.parse::<u64>()
		.ok()?
		.checked_mul(MS_PER_SECOND)?
		.checked_add(hundredths.parse::<u64>().ok()? * MS_PER_HUNDREDTH)
}

fn parse_cpu_time_ms(stat: &str) -> Option<u64> {
	// The aggregate line is "cpu ", the per-CPU lines are "cpu0 ", "cpu1 ", ...
	let ticks = stat
		.lines()
		.find_map(|line| line.strip_prefix("cpu "))?
		.split_whitespace()
		.map(|field| field.parse::<u64>().ok())
		.collect::<Option<Vec<_>>>()?;
	// The fields after softirq are steal, guest and guest_nice. The kernel
	// already counts guest in user and guest_nice in nice.
	let [user, nice, system, _idle, _iowait, irq, softirq, ..] = ticks[..]
	else {
		return None;
	};

	[user, nice, system, irq, softirq]
		.into_iter()
		.try_fold(0, u64::checked_add)?
		.checked_mul(MS_PER_TICK)
}

fn parse_meminfo_bytes(meminfo: &str, field: &str) -> Option<u64> {
	meminfo
		.lines()
		.find_map(|line| line.strip_prefix(field))?
		.trim()
		.strip_suffix(" kB")?
		.parse::<u64>()
		.ok()?
		.checked_mul(BYTES_PER_KB)
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicU64, Ordering};

	use super::*;

	const UPTIME: &str = "20.05 500.00\n";

	const STAT: &str = "\
cpu  1000 200 300 50000 4000 50 60 700 80 9
cpu0 600 100 200 25000 1000 30 40 300 50 5
cpu1 400 100 100 25000 3000 20 20 400 30 4
intr 123456 0 9 0
ctxt 987654
btime 1700000000
processes 4242
procs_running 1
procs_blocked 0
softirq 5555 1 2 3 4 5 6 7 8 9 10
";

	const MEMINFO: &str = "\
MemTotal:        2048000 kB
MemFree:          512000 kB
MemAvailable:    1024000 kB
Buffers:            1000 kB
Cached:           300000 kB
HugePages_Total:       0
Hugepagesize:       2048 kB
";

	#[tokio::test]
	async fn sampler_keeps_sampling_and_clears_failed_samples() {
		let usage = |cpu_time_ms| ResourceUsage {
			uptime_ms: 20_050,
			cpu_time_ms,
			memory_total_bytes: 2_048,
			memory_available_bytes: 1_024,
		};
		let stats = SharedStats::default();
		let published = stats.clone();
		let reads = AtomicU64::new(0);
		let (sender, mut seen) = tokio::sync::mpsc::unbounded_channel();

		let sampler = tokio::spawn(sample_every(
			Duration::from_millis(1),
			move || {
				// Report what the previous read published.
				let _ = sender.send(published.read().unwrap().resources);
				match reads.fetch_add(1, Ordering::Relaxed) {
					1 => Err(io::Error::other("no /proc")),
					read => Ok(usage(read)),
				}
			},
			stats,
		));

		for expected in [None, Some(usage(0)), None, Some(usage(2))] {
			assert_eq!(seen.recv().await, Some(expected));
		}
		sampler.abort();
	}

	#[test]
	fn parses_whole_enclave_usage() {
		assert_eq!(
			parse_resource_usage(UPTIME, STAT, MEMINFO),
			Some(ResourceUsage {
				uptime_ms: 20_050,
				// (1000 + 200 + 300 + 50 + 60) ticks of 10 ms
				cpu_time_ms: 16_100,
				memory_total_bytes: 2_097_152_000,
				memory_available_bytes: 1_048_576_000,
			})
		);
	}

	#[test]
	fn rejects_malformed_uptime() {
		for uptime in [
			"",
			"abc.05 500.00\n",
			"-20.05 500.00\n",
			"20.ab 500.00\n",
			// not in hundredths of a second
			"20 500\n",
			"20.5 500.0\n",
			"20.050 500.000\n",
			// the conversion to milliseconds overflows
			"18446744073709551615.00 500.00\n",
			// adding the hundredths overflows
			"18446744073709551.99 500.00\n",
		] {
			assert_eq!(
				parse_resource_usage(uptime, STAT, MEMINFO),
				None,
				"{uptime:?}"
			);
		}
	}

	#[test]
	fn rejects_malformed_stat() {
		for stat in [
			"",
			// per-CPU lines only
			"cpu0 600 100 200 25000 1000 30 40 300 50 5\n",
			// no softirq
			"cpu  1000 200 300 50000 4000 50\n",
			"cpu  1000 abc 300 50000 4000 50 60 700 80 9\n",
			"cpu  -1 200 300 50000 4000 50 60 700 80 9\n",
			// the sum of ticks overflows
			"cpu  18446744073709551615 1 0 0 0 0 0 0 0 0\n",
			// the conversion to milliseconds overflows
			"cpu  18446744073709551615 0 0 0 0 0 0 0 0 0\n",
		] {
			assert_eq!(
				parse_resource_usage(UPTIME, stat, MEMINFO),
				None,
				"{stat:?}"
			);
		}
	}

	#[test]
	fn rejects_malformed_meminfo() {
		for meminfo in [
			"",
			"MemTotal: 2048000 kB\n",
			"MemAvailable: 1024000 kB\n",
			"MemTotal: 2048000 kB\nMemAvailable:\n",
			"MemTotal: 2048000 kB\nMemAvailable: abc kB\n",
			// no unit
			"MemTotal: 2048000 kB\nMemAvailable: 1024000\n",
			// the conversion to bytes overflows
			"MemTotal: 18446744073709551615 kB\nMemAvailable: 1024000 kB\n",
		] {
			assert_eq!(
				parse_resource_usage(UPTIME, STAT, meminfo),
				None,
				"{meminfo:?}"
			);
		}
	}

	#[cfg(target_os = "linux")]
	#[test]
	fn reads_usage_from_proc() {
		let usage = read_resource_usage().unwrap();

		assert!(usage.uptime_ms > 0);
		assert!(usage.cpu_time_ms > 0);
		assert!(usage.memory_available_bytes > 0);
		assert!(usage.memory_available_bytes <= usage.memory_total_bytes);
	}
}
