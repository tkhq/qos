use qos_key_set::{QuorumKeys, seed::QuorumSeed};

pub const SEED_HEX: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

pub fn quorum() -> QuorumKeys {
	QuorumKeys::from_seed(QuorumSeed::from_file_contents(SEED_HEX).unwrap())
		.unwrap()
}
