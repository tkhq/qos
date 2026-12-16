use qos_key_set::{QuorumKeyId, VerifyingKey, seed::QuorumSeed};

pub const SEED_HEX: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

pub fn quorum() -> VerifyingKey<QuorumKeyId> {
	QuorumSeed::from_file_contents(SEED_HEX)
		.and_then(QuorumSeed::verifying_key)
		.unwrap()
}
