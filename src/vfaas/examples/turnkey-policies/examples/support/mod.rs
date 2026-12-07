use borsh::BorshSerialize;
use serde::Deserialize;
use vfaas_sdk::{
	Context, Decision, PolicyRequest, ProgramHash, testing::mock_context,
};

#[derive(Deserialize)]
struct Fixture<T> {
	name: String,
	input: T,
	allow: bool,
}

pub fn check<T: serde::de::DeserializeOwned + BorshSerialize>(
	evaluate: fn(&Context, PolicyRequest) -> Decision,
	name: &str,
	json: &str,
) {
	let fixtures = serde_json::from_str::<Vec<Fixture<T>>>(json).unwrap();
	let context = mock_context();
	let mut wasm_cases = Vec::new();

	for fixture in fixtures {
		let input = borsh::to_vec(&fixture.input).unwrap();
		wasm_cases.push(serde_json::json!({ "name": fixture.name, "input": input, "allow": fixture.allow }));
		let request = PolicyRequest {
			program_hash: ProgramHash::new([0xa7; 32]),
			input_hash: [0x6d; 32],
			input: input.clone(),
			program: None,
		};
		let decision = evaluate(&context, request);
		assert_eq!(
			matches!(decision, Decision::Allow),
			fixture.allow,
			"{}: {decision:?}",
			fixture.name
		);

		let mut trailing = input;
		trailing.push(0xff);
		let malformed = PolicyRequest {
			program_hash: ProgramHash::new([0xa7; 32]),
			input_hash: [0x6d; 32],
			input: trailing,
			program: None,
		};
		assert!(matches!(evaluate(&context, malformed), Decision::Deny(_)));

		if let Some(directory) = std::env::var_os("VFAAS_CASE_OUT") {
			let directory = std::path::PathBuf::from(directory);
			std::fs::create_dir_all(&directory).unwrap();
			std::fs::write(
				directory.join(format!("{name}.json")),
				serde_json::to_vec(&wasm_cases).unwrap(),
			)
			.unwrap();
		}
	}

	let malformed = PolicyRequest {
		program_hash: ProgramHash::new([0xa7; 32]),
		input_hash: [0x6d; 32],
		input: vec![0xff],
		program: None,
	};
	assert!(matches!(evaluate(&context, malformed), Decision::Deny(_)));
}
