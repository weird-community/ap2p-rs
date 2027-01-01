use ap2p_core::EntropySource;

/// OS-backed CSPRNG implementing `ap2p_core::EntropySource`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRng;

impl EntropySource for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG failure");
    }
}

/// Generates a fresh 32-char lowercase hex relay peer ID.
pub fn generate_peer_id() -> String {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).expect("OS CSPRNG failure");
    ap2p_core::derivations::to_hex(&raw)
}
