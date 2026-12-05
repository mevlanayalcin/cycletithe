#[inline(always)]
fn round_q16(val: i64) -> i64 {
    if val >= 0 { (val + 32768) >> 16 } else { -((-val + 32768) >> 16) }
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let n_rows = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let scale_q16 = i32::from_le_bytes(input[8..12].try_into().unwrap()) as i64;
    let bias = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    let need = 16 + dim + n_rows * dim;
    if input.len() < need || dim == 0 { return; }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..need];
    out.reserve(n_rows * 2);
    for row in mat.chunks_exact(dim) {
        let mut acc: i64 = 0;
        for (&a, &b) in row.iter().zip(query.iter()) {
            acc += (a as i8 as i64) * (b as i8 as i64);
        }
        let scaled = round_q16(acc * scale_q16) + bias;
        out.extend_from_slice(&(scaled.clamp(-32768, 32767) as i16).to_le_bytes());
    }
}
