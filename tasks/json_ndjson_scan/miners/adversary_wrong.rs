pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 12 { return; }
    let c: u64 = (input.len() / 32) as u64;
    out.extend_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
}
