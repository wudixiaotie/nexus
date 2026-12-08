//! Short deterministic run over every parser. A panic fails the process.
//! Usage: cargo run --manifest-path fuzz/Cargo.toml -- 300

fn main() {
    let iters: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    let mut state = 0xdecafbad_c0ffee_u64;
    for _ in 0..iters {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let n = (state as usize) % 512;
        let mut buf = vec![0u8; n];
        for b in &mut buf {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (state >> 33) as u8;
        }
        nexus::fuzz::exercise(&buf);
    }
}
