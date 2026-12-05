pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    out.resize(n_proofs * 32, 0x42);
}
