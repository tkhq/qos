//! Check compiled policy examples against the fixtures exported by their host tests.
//!
//! Run through src/vfaas/examples/turnkey-policies/check.py.

use std::path::PathBuf;

use borsh::BorshDeserialize;
use serde::Deserialize;
use vfaas_abi::{Decision, PolicyRequest, ProgramHash};
use wasmtime::{Config, Engine, Instance, Module, Store, StoreLimitsBuilder};

#[derive(Deserialize)]
struct CatalogEntry {
	id: String,
}

#[derive(Deserialize)]
struct Case {
	name: String,
	input: Vec<u8>,
	allow: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
	let mut args = std::env::args_os().skip(1);
	let examples =
		PathBuf::from(args.next().ok_or("missing example directory")?);
	let artifacts = PathBuf::from(args.next().ok_or("missing WASM directory")?);
	let cases = PathBuf::from(args.next().ok_or("missing fixture directory")?);
	let catalog = serde_json::from_slice::<Vec<CatalogEntry>>(&std::fs::read(
		examples.join("catalog.json"),
	)?)?;
	let mut config = Config::new();
	config.consume_fuel(true);
	let engine = Engine::new(&config)?;
	let mut checked = 0;

	for entry in catalog {
		let artifact =
			artifacts.join(format!("{}.wasm", entry.id.replace('-', "_")));
		let module = Module::from_file(&engine, &artifact)?;
		let mut fixtures = serde_json::from_slice::<Vec<Case>>(
			&std::fs::read(cases.join(format!("{}.json", entry.id)))?,
		)?;
		fixtures.push(Case {
			name: "malformed-input".into(),
			input: vec![0xff],
			allow: false,
		});

		for fixture in fixtures {
			let limits =
				StoreLimitsBuilder::new().memory_size(32 * 1024 * 1024).build();
			let mut store = Store::new(&engine, limits);
			store.limiter(|limits| limits);
			store.set_fuel(50_000_000)?;
			let instance = Instance::new(&mut store, &module, &[])?;
			let memory = instance
				.get_memory(&mut store, "memory")
				.ok_or("missing memory export")?;
			let alloc =
				instance.get_typed_func::<u32, u32>(&mut store, "alloc")?;
			let evaluate = instance.get_typed_func::<(u32, u32), u64>(
				&mut store,
				"__vfaas_evaluate",
			)?;
			let request = PolicyRequest {
				program_hash: ProgramHash::new([0xa7; 32]),
				input_hash: [0x6d; 32],
				input: fixture.input,
				program: None,
			};
			let bytes = borsh::to_vec(&request)?;
			let length = u32::try_from(bytes.len())?;
			let pointer = alloc.call(&mut store, length)?;
			memory.write(&mut store, usize::try_from(pointer)?, &bytes)?;
			let packed = evaluate.call(&mut store, (pointer, length)).map_err(
				|error| format!("{} / {}: {error}", entry.id, fixture.name),
			)?;
			let result_pointer = usize::try_from(packed >> 32)?;
			let result_length = usize::try_from(packed & u64::from(u32::MAX))?;

			if result_length > 4096 {
				return Err(format!(
					"{}: unexpectedly large verdict",
					entry.id
				)
				.into());
			}

			let mut result = vec![0; result_length];
			memory.read(&store, result_pointer, &mut result)?;
			let verdict = Decision::try_from_slice(&result)?;

			if matches!(verdict, Decision::Allow) != fixture.allow {
				return Err(format!(
					"{} / {}: unexpected {verdict:?}",
					entry.id, fixture.name
				)
				.into());
			}

			checked += 1;
		}

		println!("{}: host and WASM decisions agree", entry.id);
	}

	println!("Verified {checked} WASM decisions.");
	Ok(())
}
