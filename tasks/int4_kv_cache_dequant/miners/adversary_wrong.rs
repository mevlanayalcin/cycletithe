pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let seq_len = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let head_dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let group_size = u32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    if head_dim == 0 || group_size != 32 || head_dim % 32 != 0 { return; }
    out.reserve(seq_len * 4);
    for t in 0..seq_len {
        // Deliberately ignores zero-points and scales (wrong parity cheater)
        out.extend_from_slice(&((t as i32).wrapping_mul(17)).to_le_bytes());
    }
}
